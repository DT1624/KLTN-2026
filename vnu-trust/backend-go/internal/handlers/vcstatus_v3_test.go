package handlers

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/services"
)

// ---- Ma tran quyen doi trang thai van bang (KE-HOACH-2026-12-22 muc 2; THIET-KE-V3 muc 3.1) ----
// thu hoi: don vi tu thu hoi / cap tren hien hanh / hoi dong (giao dich thuc thi multisig); quan tri vien KHONG thu hoi
// van bang don vi khac. tam ngung: them quan tri vien. kich hoat lai: quan tri vien hoac hoi dong.
// Quyen hoi dong doc tu chuoi (owners(root)), khong tu entities.role.

const addrParentIssuer = "0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c"

func statusViews(t *testing.T) map[string]viewFn {
	v := batchStatusFx(t)
	v["get_identity"] = identityView(t, map[string]string{
		fxIssuer1Addr:    "v3-chain/view-get_identity-issuer-active.json",
		fxAdminAddr:      "v3-chain/view-get_identity-admin-active.json",
		addrParentIssuer: "v3-chain/view-get_identity-issuer-cha.json",
		fxMsOwner2:       "v3-chain/view-get_identity-nguoi-hoc.json", // thanh vien hoi dong: KHONG la admin, KHONG la issuer
		fxHolderAddr:     "v3-chain/view-get_identity-nguoi-hoc.json",
		fxRootAddr:       "v3-chain/view-get_identity-root.json",
	})
	v["get_root_admin"] = fixed(200, []any{fxMsAcct})
	v["owners"] = fixed(200, []any{[]any{fxMsOwner1, fxMsOwner2}})
	v["get_delegator"] = func(args []any) (int, any) {
		if a, _ := args[0].(string); a == fxIssuer1Addr {
			return 200, []any{addrParentIssuer} // issuer1 do addrParentIssuer uy quyen
		}
		return 200, []any{"0x0"}
	}
	return v
}

// authorizeVCStatus (khong CSDL): ma tran quyen day du.
func TestAuthorizeVCStatusMatrix(t *testing.T) {
	const (
		notRevoke  = "Chỉ đơn vị cấp, đơn vị cấp trên hoặc Hội đồng mới thu hồi được văn bằng"
		adminNo    = "Quản trị viên không thu hồi được văn bằng của đơn vị khác — hãy trình Hội đồng"
		notSuspend = "Chỉ đơn vị cấp, đơn vị cấp trên, quản trị viên hoặc Hội đồng mới tạm ngưng được văn bằng"
		notReinst  = "Chỉ quản trị viên hoặc Hội đồng mới kích hoạt lại được văn bằng đã tạm ngưng"
		councilMsg = "Giao dịch thực thi của hội đồng chỉ dành cho thành viên hội đồng"
	)
	cases := []struct {
		name     string
		actor    string
		action   string
		multisig bool
		wantCode int
		wantSub  string
		wantWho  vcWho
	}{
		{"don vi tu thu hoi", fxIssuer1Addr, "revoke", false, 0, "", vcWho{}},
		{"don vi tu tam ngung", fxIssuer1Addr, "suspend", false, 0, "", vcWho{}},
		{"don vi KHONG tu kich hoat lai", fxIssuer1Addr, "reinstate", false, 403, notReinst, vcWho{}},
		{"cap tren thu hoi", addrParentIssuer, "revoke", false, 0, "", vcWho{parent: true}},
		{"cap tren tam ngung", addrParentIssuer, "suspend", false, 0, "", vcWho{parent: true}},
		{"cap tren KHONG kich hoat lai", addrParentIssuer, "reinstate", false, 403, notReinst, vcWho{}},
		// Quan tri vien: thu hoi VC don vi khac => 403; tam ngung / kich hoat lai => duoc.
		{"admin thu hoi VC don vi khac", fxAdminAddr, "revoke", false, 403, adminNo, vcWho{}},
		{"admin tam ngung VC don vi khac", fxAdminAddr, "suspend", false, 0, "", vcWho{admin: true}},
		{"admin kich hoat lai VC don vi khac", fxAdminAddr, "reinstate", false, 0, "", vcWho{admin: true}},
		// Thanh vien hoi dong dung giao dich THUONG: khong co quyen (phai thuc thi multisig).
		{"thanh vien hoi dong, giao dich thuong, thu hoi", fxMsOwner2, "revoke", false, 403, notRevoke, vcWho{}},
		{"thanh vien hoi dong, giao dich thuong, tam ngung", fxMsOwner2, "suspend", false, 403, notSuspend, vcWho{}},
		{"thanh vien hoi dong, giao dich thuong, kich hoat lai", fxMsOwner2, "reinstate", false, 403, notReinst, vcWho{}},
		// Multisig: chi thanh vien hoi dong.
		{"multisig boi thanh vien hoi dong, thu hoi", fxMsOwner2, "revoke", true, 0, "", vcWho{multisig: true}},
		{"multisig boi thanh vien hoi dong, kich hoat lai", fxMsOwner2, "reinstate", true, 0, "", vcWho{multisig: true}},
		{"multisig boi nguoi ngoai hoi dong (admin)", fxAdminAddr, "revoke", true, 403, councilMsg, vcWho{}},
		{"multisig boi chinh don vi cap", fxIssuer1Addr, "revoke", true, 403, councilMsg, vcWho{}},
		{"multisig boi nguoi hoc", fxHolderAddr, "suspend", true, 403, councilMsg, vcWho{}},
		// Nguoi la / nguoi hoc voi giao dich thuong.
		{"nguoi hoc thu hoi", fxHolderAddr, "revoke", false, 403, notRevoke, vcWho{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newChainAPI(t, statusViews(t))
			a.Cfg.ContractAddress = v3Pkg
			w, err := a.authorizeVCStatus(ctx(), &db.Entity{Address: c.actor, Role: "holder"}, fxIssuer1Addr, c.action, c.multisig)
			if c.wantCode == 0 {
				if err != nil || w != c.wantWho {
					t.Fatalf("w=%+v err=%v, mong %+v", w, err, c.wantWho)
				}
				return
			}
			mustErr(t, err, c.wantCode, c.wantSub)
		})
	}
	// Root con la VI DON ky giao dich thuong: duoc thu hoi moi van bang (chua chuyen cho hoi dong).
	t.Run("root vi don thu hoi bang giao dich thuong", func(t *testing.T) {
		v := statusViews(t)
		v["get_root_admin"] = fixed(200, []any{fxRootAddr})
		a, _ := newChainAPI(t, v)
		if _, err := a.authorizeVCStatus(ctx(), &db.Entity{Address: fxRootAddr, Role: "root"}, fxIssuer1Addr, "revoke", false); err != nil {
			t.Fatal(err)
		}
	})
	// Chuoi khong doc duoc => 502, khong bao gio "khong co quyen" / "co quyen".
	t.Run("get_identity loi => 502", func(t *testing.T) {
		v := statusViews(t)
		v["get_identity"] = fixed(500, map[string]any{"message": "boom"})
		a, _ := newChainAPI(t, v)
		_, err := a.authorizeVCStatus(ctx(), &db.Entity{Address: fxAdminAddr}, fxIssuer1Addr, "revoke", false)
		mustErr(t, err, 502, "Không đọc được")
	})
	t.Run("owners loi => 502 (multisig)", func(t *testing.T) {
		v := statusViews(t)
		v["owners"] = fixed(500, map[string]any{"message": "boom"})
		a, _ := newChainAPI(t, v)
		_, err := a.authorizeVCStatus(ctx(), &db.Entity{Address: fxMsOwner2}, fxIssuer1Addr, "revoke", true)
		mustErr(t, err, 502, "Không đọc được")
	})
}

// seedB1 ghi lo B1 (issuer1, [0,4)) + 4 van bang idx 0..3 (khop get_batch_status cua fixture).
func seedB1(t *testing.T, e *env) {
	t.Helper()
	insertTestBatch(t, e, fxIssuer1Addr, fxRootB1, 0, 4)
	b, err := e.st.BatchByRoot(ctx(), fxRootB1)
	if err != nil || b == nil {
		t.Fatal(err)
	}
	var items []services.SaveVCItem
	for i := 0; i < 4; i++ {
		items = append(items, services.SaveVCItem{
			VCID: fmt.Sprintf("b1-vc-%04d", i), StatusIndex: i, ContentHash: fmt.Sprintf("0x%064x", 0x500+i), ProofValue: strings.Repeat("ab", 64),
			MerkleProof: []string{}, Envelope: map[string]any{"v": 1}, InboxTag: fmt.Sprintf("0x%032x", 0x700+i),
			AckHash: fmt.Sprintf("0x%064x", 0x900+i), IssuedAt: time.Unix(1797929000, 0),
		})
	}
	if err := e.st.SaveBatchItems(ctx(), b, items); err != nil {
		t.Fatal(err)
	}
}

func statusEnv(t *testing.T) *env {
	e := newEnv(t, v3Pkg, statusViews(t))
	e.entity(fxIssuer1Addr, "issuer")
	e.entity(fxAdminAddr, "admin")
	e.entity(addrParentIssuer, "issuer")
	e.entity(fxMsOwner2, "holder") // thanh vien hoi dong CHI la holder trong chi muc
	e.entity(fxHolderAddr, "holder")
	seedB1(t, e)
	return e
}

func vcRow(t *testing.T, e *env, id string) *db.Credential {
	t.Helper()
	c, err := e.st.VCByID(ctx(), id)
	if err != nil || c == nil {
		t.Fatalf("%s: %v", id, err)
	}
	return c
}

func body0(tx string) string { return fmt.Sprintf(`{"reasonCode":0,"txHash":%q}`, tx) }

// multisig derived tx: giao dich THUC THI that (multisig/31) thanh lenh status_list::<fn>, ban dan xuat nhu chain/v3_fixture_test.go.
func msStatusTx(t *testing.T, fn string, args []any, sender string, ev map[string]any) map[string]any {
	t.Helper()
	tx := fxTxJSON(t, "multisig/31-execute-with-explicit-payload.json")
	p := tx["payload"].(map[string]any)["transaction_payload"].(map[string]any)
	p["function"] = v3Pkg + "::status_list::" + fn
	p["arguments"] = args
	tx["sender"] = sender
	evs := []any{}
	for _, x := range tx["events"].([]any) {
		m := x.(map[string]any)
		switch m["type"] {
		case "0x1::multisig_account::TransactionExecutionFailed":
			delete(m["data"].(map[string]any), "execution_error")
			m["type"] = "0x1::multisig_account::TransactionExecutionSucceeded"
			m["data"].(map[string]any)["executor"] = sender
		case "0x1::multisig_account::Vote":
			m["data"].(map[string]any)["owner"] = sender
		}
		evs = append(evs, m)
	}
	if ev != nil {
		evs = append(evs, map[string]any{"type": v3Pkg + "::status_list::StatusChangedEvent", "data": ev, "guid": map[string]any{}, "sequence_number": "0"})
	}
	tx["events"] = evs
	return tx
}

func TestChangeVCStatusMatrixHTTP(t *testing.T) {
	revokeTx := fxTxJSON(t, "v3-chain/tx-revoke_one.json") // issuer1 thu hoi chi so 0
	revokeHash := revokeTx["hash"].(string)

	t.Run("don vi tu thu hoi: 200, ghi chi chi muc + nhat ky", func(t *testing.T) {
		e := statusEnv(t)
		putTx(t, e.f, revokeTx)
		e.want(200, "", "POST", "/api/issuer/credentials/b1-vc-0000/revoke", fxIssuer1Addr, body0(revokeHash))
		vc := vcRow(t, e, "b1-vc-0000")
		if vc.Status != "revoked" || vc.StatusReason == nil || *vc.StatusReason != "RC00" || vc.StatusTxHash == nil || *vc.StatusTxHash != revokeHash {
			t.Fatalf("hang sau thu hoi: %+v", vc)
		}
		var n int
		_ = e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM audit_log WHERE action=$1 AND detail->>'byCouncil'='false'`, services.AuditVCRevoke).Scan(&n)
		if n != 1 {
			t.Fatalf("nhat ky vc.revoke: %d", n)
		}
		// Phat lai (cung giao dich, van bang da revoked): 409, khong ghi lai.
		e.want(409, "VC đã bị thu hồi, không đổi được nữa", "POST", "/api/issuer/credentials/b1-vc-0000/revoke", fxIssuer1Addr, body0(revokeHash))
	})
	t.Run("admin thu hoi VC don vi khac => 403 (ca tuyen admin)", func(t *testing.T) {
		e := statusEnv(t)
		putTx(t, e.f, revokeTx)
		e.want(403, "Quản trị viên không thu hồi được văn bằng của đơn vị khác", "POST", "/api/admin/credentials/b1-vc-0000/revoke", fxAdminAddr, body0(revokeHash))
		if vcRow(t, e, "b1-vc-0000").Status != "active" {
			t.Fatal("bi tu choi nhung van doi trang thai")
		}
		// Tuyen batch cung vay.
		e.want(403, "Quản trị viên không thu hồi được văn bằng của đơn vị khác", "POST", "/api/admin/credentials/batch", fxAdminAddr,
			fmt.Sprintf(`{"action":"revoke","vcIds":["b1-vc-0000"],"reasonCode":0,"txHash":%q}`, revokeHash))
	})
	t.Run("thanh vien hoi dong dung giao dich thuong thu hoi => 403", func(t *testing.T) {
		e := statusEnv(t)
		putTx(t, e.f, revokeTx)
		e.want(403, "Chỉ đơn vị cấp, đơn vị cấp trên hoặc Hội đồng mới thu hồi được văn bằng", "POST",
			"/api/admin/credentials/b1-vc-0000/revoke", fxMsOwner2, body0(revokeHash))
		if vcRow(t, e, "b1-vc-0000").Status != "active" {
			t.Fatal("bi tu choi nhung van doi trang thai")
		}
	})
	t.Run("multisig cua nguoi NGOAI hoi dong => 403 (tuyen admin voi admin; tuyen issuer voi issuer)", func(t *testing.T) {
		e := statusEnv(t)
		for _, c := range []struct{ who, path string }{
			{fxAdminAddr, "/api/admin/credentials/b1-vc-0003/revoke"},
			{fxIssuer1Addr, "/api/issuer/credentials/b1-vc-0003/revoke"},
		} {
			tx := msStatusTx(t, "revoke_one", []any{fxIssuer1Addr, "3", 0}, c.who, map[string]any{
				"issuer": fxIssuer1Addr, "by": fxMsAcct, "action": 0, "changed": []any{"3"}, "reason_code": 0, "at": "1"})
			h := putTx(t, e.f, tx)
			e.want(403, "Giao dịch thực thi của hội đồng chỉ dành cho thành viên hội đồng", "POST", c.path, c.who, body0(h))
		}
		if vcRow(t, e, "b1-vc-0003").Status != "active" {
			t.Fatal("bi tu choi nhung van doi trang thai")
		}
	})
	t.Run("multisig hop le cua thanh vien hoi dong => 200 (du la holder trong chi muc), nhat ky byCouncil", func(t *testing.T) {
		e := statusEnv(t)
		tx := msStatusTx(t, "revoke_one", []any{fxIssuer1Addr, "3", 0}, fxMsOwner2, map[string]any{
			"issuer": fxIssuer1Addr, "by": fxMsAcct, "action": 0, "changed": []any{"3"}, "reason_code": 0, "at": "1"})
		h := putTx(t, e.f, tx)
		e.want(200, "", "POST", "/api/admin/credentials/b1-vc-0003/revoke", fxMsOwner2, body0(h))
		if vcRow(t, e, "b1-vc-0003").Status != "revoked" {
			t.Fatal("khong thu hoi")
		}
		var n int
		_ = e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM audit_log WHERE action=$1 AND detail->>'byCouncil'='true'`, services.AuditVCRevoke).Scan(&n)
		if n != 1 {
			t.Fatalf("nhat ky byCouncil: %d", n)
		}
	})
	t.Run("multisig: hoi dong KHAC root hien tai (multisig la) => 400", func(t *testing.T) {
		e := statusEnv(t)
		e.f.mu.Lock()
		e.f.mu.Unlock()
		v := statusViews(t)
		_ = v
		tx := msStatusTx(t, "revoke_one", []any{fxIssuer1Addr, "3", 0}, fxMsOwner2, map[string]any{
			"issuer": fxIssuer1Addr, "by": fxMsAcct, "action": 0, "changed": []any{"3"}, "reason_code": 0, "at": "1"})
		tx["payload"].(map[string]any)["multisig_address"] = fxAdminAddr // khong phai root tren chuoi
		for _, x := range tx["events"].([]any) {
			m := x.(map[string]any)
			if strings.HasSuffix(m["type"].(string), "TransactionExecutionSucceeded") {
				m["data"].(map[string]any)["multisig_account"] = fxAdminAddr
			}
		}
		h := putTx(t, e.f, tx)
		e.want(400, "không phải root hiện tại trên chuỗi", "POST", "/api/admin/credentials/b1-vc-0003/revoke", fxMsOwner2, body0(h))
	})
	t.Run("admin tam ngung VC don vi khac => 200", func(t *testing.T) {
		e := statusEnv(t)
		tx := fxTxJSON(t, "v3-chain/tx-suspend_one.json") // issuer1 tam ngung chi so 1; doi nguoi gui thanh admin1
		tx["sender"] = fxAdminAddr
		eventOf(t, tx, "::StatusChangedEvent")["by"] = fxAdminAddr
		h := putTx(t, e.f, tx)
		e.want(200, "", "POST", "/api/admin/credentials/b1-vc-0001/suspend", fxAdminAddr, body0(h))
		if vcRow(t, e, "b1-vc-0001").Status != "suspended" {
			t.Fatal("khong tam ngung")
		}
	})
	t.Run("thu hoi thieu/ma ly do sai, reason chu => 400 truoc moi truy van chuoi", func(t *testing.T) {
		e := statusEnv(t)
		tx := "0x" + strings.Repeat("ab", 32)
		e.want(400, `unknown field "reason"`, "POST", "/api/issuer/credentials/b1-vc-0000/revoke", fxIssuer1Addr, fmt.Sprintf(`{"reason":"sai","txHash":%q}`, tx))
		e.want(400, "Thiếu reasonCode", "POST", "/api/issuer/credentials/b1-vc-0000/revoke", fxIssuer1Addr, fmt.Sprintf(`{"txHash":%q}`, tx))
		e.want(400, "reasonCode: phải là số nguyên trong khoảng 0..8", "POST", "/api/issuer/credentials/b1-vc-0000/revoke", fxIssuer1Addr, fmt.Sprintf(`{"reasonCode":9,"txHash":%q}`, tx))
		if n := e.f.count("tx"); n != 0 {
			t.Errorf("khong duoc doc giao dich: %d", n)
		}
	})
	t.Run("su kien lech ma ly do hoac hanh dong => 400, khong ghi", func(t *testing.T) {
		for _, f := range []struct {
			field string
			val   any
		}{{"reason_code", 3}, {"action", 1}, {"issuer", fxAdminAddr}} {
			e := statusEnv(t)
			tx := fxTxJSON(t, "v3-chain/tx-revoke_one.json")
			eventOf(t, tx, "::StatusChangedEvent")[f.field] = f.val
			h := putTx(t, e.f, tx)
			e.want(400, "StatusChangedEvent không khớp đơn vị cấp, hành động hoặc mã lý do của giao dịch", "POST",
				"/api/issuer/credentials/b1-vc-0000/revoke", fxIssuer1Addr, body0(h))
			if vcRow(t, e, "b1-vc-0000").Status != "active" {
				t.Fatalf("%s lech: van doi trang thai", f.field)
			}
		}
	})
	t.Run("giao dich da cu (bit tren chuoi khac) => 409", func(t *testing.T) {
		e := statusEnv(t)
		// Giao dich that tx-suspend_one tam ngung chi so 1; dung no de THU HOI chi so 1 la sai ham => 400 truoc khi toi buoc nay.
		// Cu: thu hoi chi so 1 bang giao dich revoke_one dan xuat nhung bit revoked cua chi so 1 tren chuoi la 0 (chi suspended) => 409.
		tx := fxTxJSON(t, "v3-chain/tx-revoke_one.json")
		tx["payload"].(map[string]any)["arguments"] = []any{fxIssuer1Addr, "1", 0}
		eventOf(t, tx, "::StatusChangedEvent")["changed"] = []any{"1"}
		h := putTx(t, e.f, tx)
		e.want(409, "Trạng thái trên chuỗi đã khác trạng thái giao dịch này đặt — giao dịch đã cũ", "POST",
			"/api/issuer/credentials/b1-vc-0001/revoke", fxIssuer1Addr, body0(h))
		if vcRow(t, e, "b1-vc-0001").Status != "active" {
			t.Fatal("van doi trang thai")
		}
	})
}

// ---- Dem loi goi: danh sach lo / van bang dung get_batch_status 1 lan moi <= 64 goc ----

func TestBatchListCountsChainCalls(t *testing.T) {
	e := statusEnv(t)
	// Them lo B2 (issuer1, [4,7)) de co 2 lo.
	insertTestBatch(t, e, fxIssuer1Addr, fxRootB2, 4, 3)
	before := e.f.count("get_batch_status")
	d := e.want(200, "", "GET", "/api/issuer/batches", fxIssuer1Addr, "")
	var page struct {
		Items []struct {
			MerkleRoot string         `json:"merkleRoot"`
			Counts     map[string]int `json:"counts"`
			Held       bool           `json:"held"`
			Received   int            `json:"received"`
			Count      int            `json:"count"`
		} `json:"items"`
	}
	if err := json.Unmarshal(d, &page); err != nil || len(page.Items) != 2 {
		t.Fatalf("than: %s (%v)", d, err)
	}
	if got := e.f.count("get_batch_status") - before; got != 1 {
		t.Errorf("danh sach 2 lo: get_batch_status %d lan, mong 1", got)
	}
	for _, it := range page.Items {
		switch it.MerkleRoot {
		case fxRootB1:
			// B1: giu goc (held), da tai 4/4 van bang; idx 0,2,3 thu hoi => revoked 3, con idx 1 => suspended (held).
			if !it.Held || it.Received != 4 || it.Count != 4 || it.Counts["revoked"] != 3 || it.Counts["suspended"] != 1 {
				t.Errorf("B1: %+v", it)
			}
		case fxRootB2:
			if it.Held || it.Received != 0 || it.Count != 3 {
				t.Errorf("B2: %+v", it)
			}
		default:
			t.Errorf("lo la %s", it.MerkleRoot)
		}
	}
	// Danh sach van bang: 1 lan cho moi trang (4 van bang cung goc).
	before = e.f.count("get_batch_status")
	e.want(200, "", "GET", "/api/issuer/credentials", fxIssuer1Addr, "")
	if got := e.f.count("get_batch_status") - before; got != 1 {
		t.Errorf("danh sach van bang: get_batch_status %d lan, mong 1", got)
	}
	// Khong con get_root / get_status_list.
	for _, old := range []string{"get_root", "get_status_list"} {
		if e.f.count(old) != 0 {
			t.Errorf("khong duoc goi %s", old)
		}
	}
}

// IssuerStatusNext (GET /issuer/status-list/next): doc status_list::next_index, tra {nextIndex}; tham so la => 400; loi chuoi => 502.
func TestIssuerStatusNext(t *testing.T) {
	e := newEnv(t, v3Pkg, map[string]viewFn{
		"get_identity": identityView(t, map[string]string{fxIssuer1Addr: "v3-chain/view-get_identity-issuer-active.json"}),
		"next_index":   fxV3(t, "v3-chain/view-next_index.json"), // ["10"]
	})
	e.entity(fxIssuer1Addr, "issuer")
	e.entity(fxHolderAddr, "holder")
	d := e.want(200, "", "GET", "/api/issuer/status-list/next", fxIssuer1Addr, "")
	var got struct {
		NextIndex int `json:"nextIndex"`
	}
	if err := json.Unmarshal(d, &got); err != nil || got.NextIndex != 10 {
		t.Fatalf("than %s: nextIndex %d, mong 10 (chep tu fixture view-next_index.json)", d, got.NextIndex)
	}
	if args := e.f.count("next_index"); args != 1 {
		t.Errorf("next_index %d lan, mong 1", args)
	}
	// Doi dac ta 145.35: tu choi tham so la dung cau thong nhat cua cac tuyen khac ("Tham số không được nhận: <khoa>"), khong con "không hợp lệ".
	e.want(400, "Tham số không được nhận: x", "GET", "/api/issuer/status-list/next?x=1", fxIssuer1Addr, "")
	e.want(403, "Yêu cầu vai trò: issuer", "GET", "/api/issuer/status-list/next", fxHolderAddr, "")
	e.want(404, "", "GET", "/api/issuer/status-list/free", fxIssuer1Addr, "") // tuyen cu da go
	// Loi chuoi => 502, khong doan.
	e2 := newEnv(t, v3Pkg, map[string]viewFn{
		"get_identity": identityView(t, map[string]string{fxIssuer1Addr: "v3-chain/view-get_identity-issuer-active.json"}),
		"next_index":   fixed(500, map[string]any{"message": "boom"}),
	})
	e2.entity(fxIssuer1Addr, "issuer")
	e2.want(502, "", "GET", "/api/issuer/status-list/next", fxIssuer1Addr, "")
}

// Danh sach trang thai cong khai: dem theo version cua get_list_meta - het han dem 5 s ma version khong doi thi KHONG doc lai
// 16 KB (get_status_list); version doi thi doc lai.
func TestStatusListCachedByVersion(t *testing.T) {
	var version atomicString
	version.Store("11")
	v := map[string]viewFn{
		"get_list_meta":   func([]any) (int, any) { return 200, []any{true, "10", "5", "1", version.Load(), "1797929041"} },
		"get_status_list": statusListView(bitsHex(1), bitsHex(2)),
	}
	e := newEnv(t, v3Pkg, v)
	path := "/api/status/" + fxIssuer1Addr + "/revocation"
	get := func() {
		t.Helper()
		r, _, _ := e.do("GET", path, "", "")
		if r != 200 {
			t.Fatalf("status %d", r)
		}
	}
	get()
	if e.f.count("get_list_meta") != 1 || e.f.count("get_status_list") != 1 {
		t.Fatalf("lan 1: %v", e.f.calls)
	}
	get() // trong 5 s: dem
	if e.f.count("get_list_meta") != 1 || e.f.count("get_status_list") != 1 {
		t.Fatalf("trong han dem: %v", e.f.calls)
	}
	key := fxIssuer1Addr + "|revocation"
	e.a.statusCache().Invalidate(key) // het han dem 5 s
	get()
	if e.f.count("get_list_meta") != 2 || e.f.count("get_status_list") != 1 {
		t.Fatalf("het han dem, version KHONG doi: get_list_meta %d (mong 2), get_status_list %d (mong 1)", e.f.count("get_list_meta"), e.f.count("get_status_list"))
	}
	version.Store("12")
	e.a.statusCache().Invalidate(key)
	get()
	if e.f.count("get_status_list") != 2 {
		t.Fatalf("version doi: get_status_list %d, mong 2", e.f.count("get_status_list"))
	}
	// Muc dich khac (suspension) co khoa dem rieng: doc rieng.
	r, _, _ := e.do("GET", "/api/status/"+fxIssuer1Addr+"/suspension", "", "")
	if r != 200 || e.f.count("get_status_list") != 3 {
		t.Fatalf("suspension: %d, get_status_list %d", r, e.f.count("get_status_list"))
	}
}
