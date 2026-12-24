package handlers

// 145.61 P3o: kiem kho TIEN NEO (POST /issuer/batches/check) va tra gop (POST /entities/by-address).
// Gia tri tuyet doi; thong diep/ma lay tu dac ta (docs/API.md, de xuat P3o), khong chep tu ket qua chay.
// Chay tren Postgres tam (pg_test.go) + fullnode gia co trang thai (cac fixture THAT cua tests/fixtures/v3-chain).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/services"
)

func checkBody(root string, vcType int, start, count any, items ...map[string]any) string {
	b, _ := json.Marshal(map[string]any{"root": root, "vcType": vcType, "start": start, "count": count, "items": items})
	return string(b)
}

// rowCounts dem hang cua cac bang ma kiem kho khong duoc dong toi.
func rowCounts(t *testing.T, e *env) string {
	t.Helper()
	var b, c, v, a int
	q := e.st.DB.Pool
	for sql, dst := range map[string]*int{
		`SELECT count(*) FROM vc_batches`: &b, `SELECT count(*) FROM credentials`: &c,
		`SELECT count(*) FROM vc_envelopes`: &v, `SELECT count(*) FROM audit_log`: &a,
	} {
		if err := q.QueryRow(ctx(), sql).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	return fmt.Sprintf("vc_batches=%d credentials=%d vc_envelopes=%d audit_log=%d", b, c, v, a)
}

func checkEnv(t *testing.T) *env {
	// get_identity: issuer1 mask 3 (loai 1, 2); next_index: ["10"] (fixture THAT view-next_index.json).
	e := newEnv(t, v3Pkg, map[string]viewFn{
		"get_identity": identityView(t, map[string]string{fxIssuer1Addr: "v3-chain/view-get_identity-issuer-active.json"}),
		"next_index":   fxV3(t, "v3-chain/view-next_index.json"),
	})
	e.entity(fxIssuer1Addr, "issuer")
	e.entity(fxHolderAddr, "holder")
	return e
}

func TestCheckBatchOnline(t *testing.T) {
	const next, n = 10, 4
	const check = "/api/issuer/batches/check"
	t.Run("hop le 200 ok:true; khong ghi mot hang nao", func(t *testing.T) {
		e := checkEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", next, n)
		before := rowCounts(t, e)
		d := e.want(200, "", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, n, u.items...))
		if string(d) != `{"ok":true,"problems":[]}` {
			t.Fatalf("than %s", d)
		}
		if after := rowCounts(t, e); after != before {
			t.Errorf("kiem kho ghi CSDL: %s -> %s", before, after)
		}
	})
	t.Run("vcType ngoai mat na => 403 (truoc start lech); loai trong mat na qua", func(t *testing.T) {
		e := checkEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", next, n)
		// mat na 3 = loai 1 | 2; loai 4 ngoai. start cung lech (0 != 10): 403 phai den truoc 409.
		e.want(403, "Đơn vị không được cấp loại văn bằng này (vcType 4 nằm ngoài mặt nạ 3)", "POST", check, fxIssuer1Addr, checkBody(u.root, 4, 0, n, u.items...))
		e.want(200, "", "POST", check, fxIssuer1Addr, checkBody(u.root, 2, next, n, u.items...))
		// get_identity do middleware onchain() doc roi dem (TTL) nen chi 1 lan cho ca hai yeu cau; next_index 1 lan (yeu cau 403 dung truoc).
		if c := e.f.count("next_index"); c != 1 {
			t.Errorf("next_index %d lan, mong 1 (403 mat na dung TRUOC khi hoi chi so ke tiep)", c)
		}
	})
	t.Run("start lech so voi next_index cua chuoi => 409 dung cau", func(t *testing.T) {
		e := checkEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", next, n)
		for _, s := range []int{0, 9, 11} {
			e.want(409, fmt.Sprintf("Lô phải bắt đầu đúng chỉ số kế tiếp của đơn vị: kế tiếp là 10, không phải %d", s), "POST", check, fxIssuer1Addr,
				checkBody(u.root, 1, s, n, u.items...))
		}
	})
	t.Run("goc da ghi nhan => 409; start kiem truoc goc", func(t *testing.T) {
		e := checkEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", next, n)
		insertTestBatch(t, e, fxIssuer1Addr, u.root, next, n)
		before := rowCounts(t, e)
		e.want(409, "Gốc Merkle này đã được ghi nhận", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, n, u.items...))
		e.want(409, "Lô phải bắt đầu đúng chỉ số kế tiếp", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next+1, n, u.items...))
		if after := rowCounts(t, e); after != before {
			t.Errorf("%s -> %s", before, after)
		}
	})
	t.Run("muc loi o vi tri k => problems[0].index == k; gom ca hai loi; khong ghi", func(t *testing.T) {
		e := checkEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", next, n)
		before := rowCounts(t, e)
		type res struct {
			OK       bool `json:"ok"`
			Problems []struct {
				Index   *int   `json:"index"`
				VCID    string `json:"vcId"`
				Message string `json:"message"`
			} `json:"problems"`
		}
		for k := 0; k < n; k++ {
			bad := map[string]any{}
			for kk, v := range u.items[k] {
				bad[kk] = v
			}
			bad["contentHash"] = fmt.Sprintf("0x%064x", 0xdead+k)
			items := append([]map[string]any{}, u.items...)
			items[k] = bad
			var r res
			if err := json.Unmarshal(e.want(200, "", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, n, items...)), &r); err != nil {
				t.Fatal(err)
			}
			wantMsg := fmt.Sprintf("items[%d] (%s): lá và bằng chứng Merkle không dẫn tới gốc %s", k, u.items[k]["vcId"], u.root)
			if r.OK || len(r.Problems) != 1 || r.Problems[0].Index == nil || *r.Problems[0].Index != k || r.Problems[0].VCID != u.items[k]["vcId"] || r.Problems[0].Message != wantMsg {
				t.Errorf("k=%d: %+v", k, r)
			}
		}
		// statusIndex ngoai dai [start, start+count): theo dai CUA LO kiem kho (khong phai lo da luu).
		oob := map[string]any{}
		for kk, v := range u.items[1] {
			oob[kk] = v
		}
		oob["statusIndex"] = next + n
		var r res
		_ = json.Unmarshal(e.want(200, "", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, n, u.items[0], oob)), &r)
		if len(r.Problems) != 1 || *r.Problems[0].Index != 1 || !strings.Contains(r.Problems[0].Message, fmt.Sprintf("chỉ số trạng thái %d nằm ngoài dải [%d, %d) của lô", next+n, next, next+n)) {
			t.Errorf("oob: %+v", r)
		}
		// vcId trung trong yeu cau.
		dup := map[string]any{}
		for kk, v := range u.items[1] {
			dup[kk] = v
		}
		dup["vcId"] = u.items[0]["vcId"]
		r = res{}
		_ = json.Unmarshal(e.want(200, "", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, n, u.items[0], dup)), &r)
		if len(r.Problems) != 1 || *r.Problems[0].Index != 1 || r.Problems[0].Message != "items[1]: vcId trùng lặp trong yêu cầu: "+u.items[0]["vcId"].(string) {
			t.Errorf("dup: %+v", r)
		}
		if after := rowCounts(t, e); after != before {
			t.Errorf("%s -> %s", before, after)
		}
	})
	t.Run("vcId da tai o lo khac => problem (cung cau tuyen tai)", func(t *testing.T) {
		e := checkEnv(t)
		old := buildUpload(t, fxIssuer1Addr, "a", 0, 2)
		insertTestBatch(t, e, fxIssuer1Addr, old.root, 0, 2)
		e.want(201, "", "POST", "/api/issuer/batches/"+old.root+"/items", fxIssuer1Addr, itemsJSON(old.items...))
		fresh := buildUpload(t, fxIssuer1Addr, "z", next, 2)
		clash := map[string]any{}
		for kk, v := range fresh.items[0] {
			clash[kk] = v
		}
		clash["vcId"] = old.items[0]["vcId"]
		// phong bi aad gan vcId => dung phong bi cua muc cu, chi so moi, bang chung cua lo moi.
		clash["envelope"], clash["inboxTag"] = old.items[0]["envelope"], old.items[0]["inboxTag"]
		before := rowCounts(t, e)
		d := e.want(200, "", "POST", check, fxIssuer1Addr, checkBody(fresh.root, 1, next, 2, clash, fresh.items[1]))
		if !strings.Contains(string(d), `"ok":false`) || !strings.Contains(string(d), `"index":0`) {
			t.Errorf("than %s", d)
		}
		if after := rowCounts(t, e); after != before {
			t.Errorf("%s -> %s", before, after)
		}
	})
	t.Run("thu tu dai/items 400 truoc moi cham chuoi; truong la; phan quyen", func(t *testing.T) {
		e := checkEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", next, n)
		many := make([]map[string]any, 129)
		for i := range many {
			many[i] = u.items[0]
		}
		e.want(400, "items: cần 1..128 văn bằng", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, n, many...))
		e.want(400, "items: cần 1..128 văn bằng", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, n))
		e.want(400, "count: phải là số nguyên trong khoảng 1..1024", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, 0, u.items...))
		e.want(400, "count: phải là số nguyên trong khoảng 1..1024", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, next, 1025, u.items...))
		e.want(400, "start: phải là số nguyên không âm", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, -1, n, u.items...))
		e.want(400, "start + count không được vượt quá 131072", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, 131069, 4, u.items...))
		e.want(400, `unknown field "txHash"`, "POST", check, fxIssuer1Addr, `{"txHash":"0x00","root":"`+u.root+`","vcType":1,"start":10,"count":4,"items":[]}`)
		e.want(403, "Yêu cầu vai trò: issuer", "POST", check, fxHolderAddr, checkBody(u.root, 1, next, n, u.items...))
		e.want(401, "", "POST", check, "", checkBody(u.root, 1, next, n, u.items...))
		if e.f.count("next_index") != 0 {
			t.Errorf("loi 400/401/403 khong duoc hoi next_index cua chuoi: %v", e.f.calls)
		}
	})
}

// Offline: khong biet mat na (khong 403 vi vcType), next_index = max(start+count) cua cac lo da dang ky.
func TestCheckBatchOffline(t *testing.T) {
	e := offlineEnv(t)
	e.entity(fxIssuer1Addr, "issuer")
	insertTestBatch(t, e, fxIssuer1Addr, fxRootB1, 0, 3) // next = 3
	u := buildUpload(t, fxIssuer1Addr, "a", 3, 2)
	before := rowCounts(t, e)
	const check = "/api/issuer/batches/check"
	e.want(409, "kế tiếp là 3, không phải 2", "POST", check, fxIssuer1Addr, checkBody(u.root, 1, 2, 2, u.items...))
	e.want(200, "", "POST", check, fxIssuer1Addr, checkBody(u.root, 32, 3, 2, u.items...))
	if after := rowCounts(t, e); after != before {
		t.Errorf("%s -> %s", before, after)
	}
}

// ---- Tra gop /entities/by-address ----

type countTracer struct{ n atomic.Int64 }

func (c *countTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.n.Add(1)
	return ctx
}
func (c *countTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// tracedEnv: nhu offlineEnv nhung pool dem MOI cau SQL (bai hoc 34: kiem DEM truy van, khong chi ket qua).
func tracedEnv(t *testing.T) (*env, *countTracer) {
	t.Helper()
	e := offlineEnv(t)
	cfg := e.st.DB.Pool.Config().ConnConfig.Copy()
	tr := &countTracer{}
	cfg.Tracer = tr
	pc, err := pgxpool.ParseConfig(e.st.DB.Pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig = cfg
	pool, err := pgxpool.NewWithConfig(ctx(), pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	e.a.Store = services.NewStore(&db.DB{Pool: pool})
	return e, tr
}

func TestEntitiesByAddress(t *testing.T) {
	const path = "/api/entities/by-address"
	addrsJSON := func(a ...string) string { b, _ := json.Marshal(map[string]any{"addresses": a}); return string(b) }
	pad := func(i int) string { return fmt.Sprintf("0x%064x", 0x5000+i) }

	t.Run("dung MOT truy van SQL du 1, 3 hay 128 dia chi (khong tang theo so muc)", func(t *testing.T) {
		e, tr := tracedEnv(t)
		e.entity(fxIssuer1Addr, "issuer")
		e.entity(fxHolderAddr, "holder")
		for _, n := range []int{1, 3, 128} {
			addrs := []string{fxIssuer1Addr, fxHolderAddr, pad(0)}[:min(n, 3)]
			for i := len(addrs); i < n; i++ {
				addrs = append(addrs, pad(i))
			}
			tr.n.Store(0)
			e.want(200, "", "POST", path, "", addrsJSON(addrs...))
			if got := tr.n.Load(); got != 1 {
				t.Errorf("%d dia chi: %d truy van SQL, mong DUNG 1", n, got)
			}
		}
	})
	t.Run("loi 400 khong cham CSDL", func(t *testing.T) {
		e, tr := tracedEnv(t)
		over := make([]string, 129)
		for i := range over {
			over[i] = pad(i)
		}
		e.want(400, "addresses: cần 1..128 địa chỉ", "POST", path, "", addrsJSON(over...))
		e.want(400, "addresses: cần 1..128 địa chỉ", "POST", path, "", `{"addresses":[]}`)
		e.want(400, "addresses[1]: địa chỉ ví không hợp lệ", "POST", path, "", addrsJSON(pad(0), "xyz"))
		e.want(400, `unknown field "x"`, "POST", path, "", `{"addresses":["`+pad(0)+`"],"x":1}`)
		if got := tr.n.Load(); got != 0 {
			t.Errorf("400 van cham CSDL %d lan", got)
		}
	})
	t.Run("trung => mot muc; khong co => null; khop tuyen don", func(t *testing.T) {
		e, _ := tracedEnv(t)
		e.entity(fxIssuer1Addr, "issuer")
		upper := "0x" + strings.ToUpper(fxIssuer1Addr[2:])
		ghost := "0x" + strings.Repeat("0", 60) + "beef"
		d := e.want(200, "", "POST", path, "", addrsJSON(fxIssuer1Addr, upper, ghost, "0xbeef", fxIssuer1Addr))
		var o struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(d, &o); err != nil || len(o.Items) != 2 {
			t.Fatalf("mong 2 muc: %v %s", err, d)
		}
		if o.Items[0]["address"] != fxIssuer1Addr || o.Items[1]["address"] != ghost {
			t.Errorf("thu tu/chuan hoa: %s", d)
		}
		for k, v := range o.Items[1] {
			if k != "address" && v != nil {
				t.Errorf("muc khong co: %s = %v, mong null", k, v)
			}
		}
		single := e.want(200, "", "GET", "/api/entities/by-address/"+fxIssuer1Addr, "", "")
		got, _ := json.Marshal(o.Items[0])
		var a, b map[string]any
		_ = json.Unmarshal(got, &a)
		_ = json.Unmarshal(single, &b)
		if len(a) != len(b) {
			t.Errorf("khoa khac nhau: %v vs %v", a, b)
		}
		for k, v := range b {
			if fmt.Sprint(a[k]) != fmt.Sprint(v) {
				t.Errorf("khoa %s: gop %v, don %v", k, a[k], v)
			}
		}
		if a["label"] != nil || a["email"] != nil {
			t.Errorf("label/email phai null (P-05): %v", a)
		}
	})
	_ = http.StatusOK
}
