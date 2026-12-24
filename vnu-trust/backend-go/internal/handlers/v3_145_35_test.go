package handlers

// Task 145.35 (buoc DO truoc khi sua + ca PHU lo do phu). Moi ca ghi ro dac ta (THIET-KE-V3, API.md, quyet dinh cua Supervisor)
// va ca nao DO tren ma hien tai (cho fixer) hay XANH ngay (ca phu, da chung minh bang dot bien tam).

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/services"
)

// councilMsg: cau cua middleware council() (middleware.go, KindCouncil). Dac ta 145.35 muc 5/6: MOI cho tu choi 403 vi
// "khong thuoc hoi dong" (ke ca kiem trong handler: admin/{a}/status active|revoked, admin/dids/{a}/status revoked,
// admin/authority/issuers voi bit uy quyen) deu dung dung cau nay, ca online lan offline.
const councilMsg = "Chỉ thành viên hội đồng (root) mới thực hiện được thao tác này"

// offlineEnv: dich vu o che do VERIFY_ONCHAIN=false (quyen/trang thai doc tu chi muc CSDL), qua router that.
func offlineEnv(t *testing.T) *env {
	t.Helper()
	st := testStore(t)
	cfg := &config.Config{ContractAddress: v3Pkg, VerifyOnChain: false, ChainID: 250,
		JWTSecret: strings.Repeat("s", 48), JWTExpiry: time.Hour, AuthRateLimit: 100000, RateLimitPerMin: 100000, DIDMethod: "did:vnu"}
	cc := chain.New(cfg)
	cc.UseOfflineSource(st.DB.Pool)
	a := &API{Cfg: cfg, Store: st, Chain: cc}
	return &env{t: t, a: a, h: a.Routes(), st: st, token: map[string]string{}}
}

// ---- Muc 2: offline GET /authority/root -> owners/threshold la null (khong phai [] / 0) ----
// Dac ta: authority.go ghi "owners/threshold là null khi không đọc được ... người xem phải thấy 'không đọc được',
// không phải 'hội đồng rỗng'". Offline khong co chuoi => khong doc duoc => null.
func TestOfflineAuthorityRootOwnersThresholdNull(t *testing.T) {
	e := offlineEnv(t)
	e.entity(fxRootAddr, "root")
	e.entity(fxHolderAddr, "holder")
	for _, who := range []string{fxRootAddr, fxHolderAddr} {
		d := e.want(200, "", "GET", "/api/authority/root", who, "")
		var m map[string]any
		if err := json.Unmarshal(d, &m); err != nil {
			t.Fatal(err)
		}
		if m["root"] != fxRootAddr {
			t.Fatalf("tien de: root = %v, mong %s (than %s)", m["root"], fxRootAddr, d)
		}
		if v, ok := m["owners"]; !ok || v != nil {
			t.Errorf("offline owners = %#v, mong null (than %s)", v, d)
		}
		if v, ok := m["threshold"]; !ok || v != nil {
			t.Errorf("offline threshold = %#v, mong null (than %s)", v, d)
		}
		if m["source"] != "db-index" {
			t.Errorf("source = %v", m["source"])
		}
	}
}

// ---- Muc 3: offline POST /issuer/batches voi start != next_index => 409 ----
// Dac ta (de xuat 145.35, online khong co cau rieng vi chuoi tu abort 0xbd9 truoc khi toi dich vu): chi so bat dau cua lo
// phai bang chi so ke tiep cua don vi (status_list::next_index; offline = max(start + count) cua cac lo da dang ky).
// Lech (chong dai, trung start, hoac chua dai) => 409 "Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là N, không phải S".
func TestOfflineRegisterBatchStartMustBeNext(t *testing.T) {
	e := offlineEnv(t)
	e.entity(fxIssuer1Addr, "issuer")
	insertTestBatch(t, e, fxIssuer1Addr, fxRootB1, 0, 3) // next = 3
	tx := "0x" + strings.Repeat("ab", 32)
	root := func(i int) string { return fmt.Sprintf("0x%064x", 0xabc000+i) }
	for i, start := range []int{0, 1, 2, 4, 100} { // trung start / chong dai / chong mot phan / cach quang / xa
		want := fmt.Sprintf("Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là 3, không phải %d", start)
		e.want(409, want, "POST", "/api/issuer/batches", fxIssuer1Addr, regBody(t, tx, root(i), 1, start, 2))
		if b, _ := e.st.BatchByRoot(ctx(), root(i)); b != nil {
			t.Errorf("start=%d bi tu choi nhung van ghi vc_batches", start)
		}
	}
	// Dung chi so ke tiep => 201 va ghi.
	d := e.want(201, "", "POST", "/api/issuer/batches", fxIssuer1Addr, regBody(t, tx, root(9), 1, 3, 2))
	if !strings.Contains(string(d), `"start":3`) {
		t.Errorf("than: %s", d)
	}
	if b, err := e.st.BatchByRoot(ctx(), root(9)); err != nil || b == nil || b.Start != 3 || b.Count != 2 {
		t.Fatalf("lo start=3 phai duoc ghi: %+v %v", b, err)
	}
	// Chi so ke tiep da doi thanh 5.
	e.want(409, "kế tiếp là 5, không phải 3", "POST", "/api/issuer/batches", fxIssuer1Addr, regBody(t, tx, root(10), 1, 3, 1))
	e.want(201, "", "POST", "/api/issuer/batches", fxIssuer1Addr, regBody(t, tx, root(11), 1, 5, 1))
}

// ---- Muc 4: issuedAt cua lo trong moi phan hoi tra ve lo = ISO 8601 co mili giay UTC ----
// Dac ta: 2026-12-22T10:00:00.000Z (regex ^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$). Loi hien tai: time.Time duoc ma hoa
// RFC3339Nano theo mui gio cua may (+07:00), co the bo so 0 cuoi (khong luon 3 chu so le).
func TestBatchListIssuedAtISOMillisUTC(t *testing.T) {
	oldLocal := time.Local
	time.Local = time.FixedZone("ICT", 7*3600) // mui gio may chu khac UTC de loi lo ra du may chay UTC
	defer func() { time.Local = oldLocal }()

	e := offlineEnv(t)
	e.entity(fxIssuer1Addr, "issuer")
	e.entity(fxAdminAddr, "admin")
	at := []time.Time{
		time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC),         // so le 000 (RFC3339Nano bo het)
		time.Date(2026, 12, 22, 10, 0, 0, 123456000, time.UTC), // 123456 micro -> .123
		time.Date(2026, 12, 22, 10, 0, 1, 500000000, time.UTC), // .500 (RFC3339Nano rut thanh .5)
	}
	roots := []string{fxRootB1, fxRootB2, fxRootB5}
	for i, r := range roots {
		if err := e.st.InsertBatch(ctx(), &db.VCBatch{MerkleRoot: r, IssuerAddress: fxIssuer1Addr, IssuerDID: "did:vnu:" + fxIssuer1Addr, VCType: 1,
			Start: i * 2, Count: 2, AnchorTxHash: "0x" + strings.Repeat("ee", 32), AnchoredAt: at[i]}); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"2026-12-22T10:00:01.500Z", "2026-12-22T10:00:00.123Z", "2026-12-22T10:00:00.000Z"} // moi nhat truoc
	for _, path := range []struct{ url, who string }{
		{"/api/issuer/batches", fxIssuer1Addr},
		{"/api/admin/issuers/" + fxIssuer1Addr + "/batches", fxAdminAddr},
	} {
		d := e.want(200, "", "GET", path.url, path.who, "")
		var o struct {
			Items []struct {
				MerkleRoot string `json:"merkleRoot"`
				IssuedAt   string `json:"issuedAt"`
			} `json:"items"`
		}
		if err := json.Unmarshal(d, &o); err != nil || len(o.Items) != 3 {
			t.Fatalf("%s: %v %s", path.url, err, d)
		}
		for i, it := range o.Items {
			if it.IssuedAt != want[i] {
				t.Errorf("%s: items[%d].issuedAt = %q, mong %q", path.url, i, it.IssuedAt, want[i])
			}
		}
	}
}

// ---- Muc 5/6: 403 "khong thuoc hoi dong" dung dung cau cua council() ----
// (adminstatus_v3_test.go va singlewallet_root_v3_test.go da doi ky vong sang councilMsg theo cung dac ta.)
func TestCouncilOnlyDeniedUsesCouncilMessage(t *testing.T) {
	h := "0x" + strings.Repeat("ab", 32)
	t.Run("online: admin thu hoi DID => 403 cau council, khong doc giao dich", func(t *testing.T) {
		e := adminStatusEnv(t, nil)
		e.want(403, councilMsg, "POST", "/api/admin/dids/"+fxHolderAddr+"/status", fxAdminAddr,
			fmt.Sprintf(`{"status":"revoked","reasonCode":1,"txHash":%q}`, h))
		if e.f.count("tx") != 0 {
			t.Errorf("khong duoc doc giao dich: %d", e.f.count("tx"))
		}
	})
	t.Run("online: admin cap bit uy quyen (mask 33) => 403 cau council", func(t *testing.T) {
		e := adminStatusEnv(t, nil)
		e.want(403, councilMsg, "POST", "/api/admin/authority/issuers", fxAdminAddr,
			fmt.Sprintf(`{"address":%q,"vcTypeMask":33,"expiresAt":0,"txHash":%q}`, fxHolderAddr, h))
		if e.f.count("tx") != 0 {
			t.Errorf("khong duoc doc giao dich: %d", e.f.count("tx"))
		}
	})
	t.Run("online: tam ngung DID bang admin van duoc (khong bi chan nham)", func(t *testing.T) {
		e := adminStatusEnv(t, nil)
		// qua duoc cong quyen (khong 403): loi sau do la 400 vi giao dich khong ton tai tren chuoi gia.
		got, msg, _ := e.do("POST", "/api/admin/dids/"+fxHolderAddr+"/status", fxAdminAddr,
			fmt.Sprintf(`{"status":"suspended","reasonCode":1,"txHash":%q}`, h))
		if got == 403 {
			t.Errorf("tam ngung DID la viec cua admin, nhan 403 %q", msg)
		}
	})
	t.Run("offline: admin active/revoked admin khac, thu hoi DID, cap bit uy quyen => 403 cau council", func(t *testing.T) {
		e := offlineEnv(t)
		e.entity(fxRootAddr, "root")
		e.entity(fxAdminAddr, "admin")
		e.entity(fxAdmin2Sus, "admin")
		e.entity(fxHolderAddr, "holder")
		for _, st := range []string{"active", "revoked"} {
			e.want(403, councilMsg, "POST", adminURL(fxAdmin2Sus), fxAdminAddr, adminBody(st, 1, h))
		}
		e.want(403, councilMsg, "POST", "/api/admin/dids/"+fxHolderAddr+"/status", fxAdminAddr,
			fmt.Sprintf(`{"status":"revoked","reasonCode":1,"txHash":%q}`, h))
		e.want(403, councilMsg, "POST", "/api/admin/authority/issuers", fxAdminAddr,
			fmt.Sprintf(`{"address":%q,"vcTypeMask":33,"expiresAt":0,"txHash":%q}`, fxHolderAddr, h))
	})
}

// ---- Phu (a): AdminRevokeRoot, giao dich revoke_root hop le nhung chuoi CHUA thu hoi => 409 ----
// Dac ta: API.md (/admin/batches/{root}/revoke): "get_root(root).revoked phải true (409 'Trên chuỗi gốc này chưa bị thu hồi —
// giao dịch đã cũ')". Giao dich that: tests/fixtures/v3-chain/tx-revoke_root.json (root B5, issuer1, start 8, count 2, ma 0, nguoi gui = root).
func TestAdminRevokeRootRequiresRevokedOnChain(t *testing.T) {
	revokeTx := fxTxJSON(t, "v3-chain/tx-revoke_root.json")
	hash := revokeTx["hash"].(string)
	body := fmt.Sprintf(`{"reasonCode":0,"txHash":%q}`, hash)
	path := "/api/admin/batches/" + fxRootB5 + "/revoke"
	mk := func(revoked bool) *env {
		v := statusViews(t)
		v["get_root"] = rootTuple(true, fxIssuer1Addr, 1, "8", "2", revoked)
		v["get_root_admin"] = fixed(200, []any{fxRootAddr}) // root la vi don, nguoi gui giao dich = root
		e := newEnv(t, v3Pkg, v)
		e.entity(fxRootAddr, "root")
		e.entity(fxIssuer1Addr, "issuer")
		putTx(t, e.f, revokeTx)
		insertTestBatch(t, e, fxIssuer1Addr, fxRootB5, 8, 2)
		return e
	}
	t.Run("chuoi chua thu hoi => 409, khong doi chi muc", func(t *testing.T) {
		e := mk(false)
		e.want(409, "Trên chuỗi gốc này chưa bị thu hồi — giao dịch đã cũ", "POST", path, fxRootAddr, body)
		var n int
		_ = e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM audit_log WHERE action = $1`, services.AuditVCRevokeRoot).Scan(&n)
		if n != 0 {
			t.Errorf("409 ma van ghi audit %d dong", n)
		}
	})
	t.Run("doi chung: chuoi da thu hoi => 200 {root, revoked, count}", func(t *testing.T) {
		e := mk(true)
		d := e.want(200, "", "POST", path, fxRootAddr, body)
		if !strings.Contains(string(d), `"revoked":true`) || !strings.Contains(string(d), `"count":2`) {
			t.Errorf("than: %s", d)
		}
	})
}

// ---- Phu (c): danh sach quan tri doc chuoi, dem theo roster_version ----
// Dac ta: handlers/roster.go (snapshotCache.get): get_overview moi lan; get_roles_paginated + get_dids_paginated CHI doc lai khi
// roster_version (hoac so DID) doi, hoac ban doc qua rosterRawMaxAge.
func TestRosterCacheFollowsRosterVersion(t *testing.T) {
	roles := map[string]any{}
	_ = json.Unmarshal(mustRead(t, "v3-chain/view-get_roles_paginated.json"), &roles)
	var ovFx struct{ Response []map[string]any }
	_ = json.Unmarshal(mustRead(t, "v3-chain/view-get_overview.json"), &ovFx)
	ov := ovFx.Response[0]
	version := &atomicString{}
	version.Store(ov["roster_version"].(string)) // "23" (chep tu fixture)
	adminStatus := &atomicString{}               // trang thai (so) cua admin1 tra o get_roles_paginated
	adminStatus.Store("1")

	views := map[string]viewFn{
		"get_overview": func([]any) (int, any) {
			cp := map[string]any{}
			for k, v := range ov {
				cp[k] = v
			}
			cp["roster_version"] = version.Load()
			return 200, []any{cp}
		},
		"get_roles_paginated": func([]any) (int, any) {
			page := roles["response"].([]any)[0].([]any)
			out := make([]any, len(page))
			for i, r := range page {
				cp := map[string]any{}
				for k, v := range r.(map[string]any) {
					cp[k] = v
				}
				if cp["owner"] == fxAdminAddr {
					st := 1
					if adminStatus.Load() == "2" {
						st = 2
					}
					cp["status"] = st
				}
				out[i] = cp
			}
			return 200, []any{out}
		},
		"get_dids_paginated": fxV3(t, "v3-chain/view-get_dids_paginated.json"),
	}
	a, f := newChainAPI(t, views)
	a.Cfg.ContractAddress = v3Pkg
	adminStatusOf := func(snap *chain.RosterSnapshot) string {
		for _, x := range snap.Admins {
			if x.Address == fxAdminAddr {
				return x.Status
			}
		}
		t.Fatalf("khong thay admin1 trong ao chup: %+v", snap.Admins)
		return ""
	}
	read := func() *chain.RosterSnapshot {
		s, err := a.snapshot(ctx(), 0) // maxAge 0: moi lan tinh lai tu get_overview (mo phong "da qua 5 s")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	snap := read()
	if st := adminStatusOf(snap); st != "active" {
		t.Fatalf("tien de: admin1 phai active, la %q", st)
	}
	if f.count("get_overview") != 1 || f.count("get_roles_paginated") != 1 || f.count("get_dids_paginated") != 1 {
		t.Fatalf("lan dau: overview=%d roles=%d dids=%d, mong 1/1/1", f.count("get_overview"), f.count("get_roles_paginated"), f.count("get_dids_paginated"))
	}
	// Sau khoang cho 5 s, version khong doi: chi hoi get_overview, khong doc lai danh sach.
	read()
	read()
	if f.count("get_overview") != 3 || f.count("get_roles_paginated") != 1 || f.count("get_dids_paginated") != 1 {
		t.Errorf("version khong doi: overview=%d roles=%d dids=%d, mong 3/1/1 (chi get_overview)", f.count("get_overview"), f.count("get_roles_paginated"), f.count("get_dids_paginated"))
	}
	// Version doi ngoai dich vu (khong co yeu cau ghi nao di qua API): lan doc sau phai lam moi va thay trang thai moi.
	adminStatus.Store("2")
	version.Store("24")
	snap = read()
	if st := adminStatusOf(snap); st != "revoked" {
		t.Errorf("roster_version doi 23 -> 24 nhung ao chup van %q (dung dem cu)", st)
	}
	if f.count("get_roles_paginated") != 2 || f.count("get_dids_paginated") != 2 {
		t.Errorf("sau khi version doi: roles=%d dids=%d, mong 2/2", f.count("get_roles_paginated"), f.count("get_dids_paginated"))
	}
	// Ban doc cu qua han (rosterRawMaxAge) thi doc lai du version khong doi.
	c := a.rosters()
	c.mu.Lock()
	c.raw.at = time.Now().Add(-rosterRawMaxAge - time.Second)
	c.mu.Unlock()
	read()
	if f.count("get_roles_paginated") != 3 {
		t.Errorf("ban doc qua han: roles=%d, mong 3", f.count("get_roles_paginated"))
	}
}

// ---- Phu (d): danh muc nganh cua tung don vi cach ly nhau ----
// Dac ta (145.29): "mỗi đơn vị một danh mục"; PUT chi thay danh muc cua CHINH nguoi goi (DELETE phai co WHERE issuer_address).
func TestIssuerMajorsIsolationBetweenIssuers(t *testing.T) {
	e := majorsEnv(t)
	other := addrParentIssuer
	e.entity(other, "issuer")
	put := func(who, body string) { e.want(200, "", "PUT", "/api/issuer/majors", who, body) }
	list := func(addr string) string {
		_, _, d := e.do("GET", "/api/issuers/"+addr+"/majors", "", "")
		return string(d)
	}
	put(other, `{"majors":[{"code":"7480201","name":"Cong nghe thong tin"},{"code":"7460101","name":"Toan hoc"}]}`) // cung ma 7480201 voi A
	put(fxIssuer1Addr, `{"majors":[{"code":"7480201","name":"CNTT cua A"},{"code":"7480101","name":"KHMT"},{"code":"7229030","name":"Van hoc"}]}`)
	wantB := `{"items":[{"code":"7460101","name":"Toan hoc"},{"code":"7480201","name":"Cong nghe thong tin"}],"total":2}`
	if got := list(other); got != wantB {
		t.Fatalf("B sau khi A PUT: %s, mong %s", got, wantB)
	}
	put(fxIssuer1Addr, `{"majors":[{"code":"1111111","name":"Moi cua A"}]}`) // thay toan bo cua A
	if got := list(other); got != wantB {
		t.Errorf("B sau khi A thay toan bo: %s, mong %s", got, wantB)
	}
	put(fxIssuer1Addr, `{"majors":[]}`) // A xoa het
	if got := list(other); got != wantB {
		t.Errorf("B sau khi A xoa het: %s, mong %s", got, wantB)
	}
	if got := list(fxIssuer1Addr); got != `{"items":[],"total":0}` {
		t.Errorf("A sau khi xoa het: %s", got)
	}
}

// ---- Phu (f): bien dai chi so khi tai muc lo ----
// Dac ta: planItems — chi so trang thai phai nam trong [start, start+count). start-1 va start+count bi tu choi 400 ("nằm ngoài dải"),
// start va start+count-1 duoc nhan (moi muc tai RIENG de khong lan voi cac muc khac).
func TestUploadBatchItemsIndexBoundaries(t *testing.T) {
	const start, n = 10, 4
	e := uploadEnv(t)
	u := buildUpload(t, fxIssuer1Addr, "a", start, n)
	insertTestBatch(t, e, fxIssuer1Addr, u.root, start, n)
	path := "/api/issuer/batches/" + u.root + "/items"
	withIdx := func(base map[string]any, idx int) map[string]any {
		it := map[string]any{}
		for k, v := range base {
			it[k] = v
		}
		it["statusIndex"] = idx
		return it
	}
	for _, idx := range []int{start - 1, start + n} {
		e.want(400, fmt.Sprintf("chỉ số trạng thái %d nằm ngoài dải [%d, %d) của lô", idx, start, start+n),
			"POST", path, fxIssuer1Addr, itemsJSON(withIdx(u.items[0], idx)))
	}
	var cnt int
	_ = e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM credentials`).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("bi tu choi nhung co %d hang duoc ghi", cnt)
	}
	// u.items[0] mang chi so start, u.items[n-1] mang chi so start+n-1 (bang chung Merkle dung cho dung chi so).
	for k, idx := range []int{start, start + n - 1} {
		it := u.items[[]int{0, n - 1}[k]]
		if it["statusIndex"].(int) != idx {
			t.Fatalf("bo tai: muc %d mang chi so %v, mong %d", k, it["statusIndex"], idx)
		}
		d := e.want(201, "", "POST", path, fxIssuer1Addr, itemsJSON(it))
		if !strings.Contains(string(d), `"inserted":1`) {
			t.Errorf("chi so %d phai duoc nhan: %s", idx, d)
		}
	}
}

func mustRead(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../../tests/fixtures/" + rel)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
