package handlers

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/merkle"
)

// ---- Cap lo 2 buoc (docs/API.md; THIET-KE-V3 muc 3.2, 4.4): POST /issuer/batches + /batches/{root}/items ----

func regBody(t *testing.T, tx, root string, vcType int, start, count any) string {
	return fmt.Sprintf(`{"txHash":%q,"root":%q,"vcType":%d,"start":%v,"count":%v}`, tx, root, vcType, start, count)
}

// parseRegisterBatchBody (khong CSDL): bien count 1..1024 (MAX_BATCH_SIZE) va start + count <= 131072 (LIST_SIZE).
func TestParseRegisterBatchBody(t *testing.T) {
	tx := "0x" + strings.Repeat("ab", 32)
	parse := func(start, count any) error {
		r := httptest.NewRequest("POST", "/", strings.NewReader(regBody(t, tx, rootH, 1, start, count)))
		_, _, _, _, _, err := parseRegisterBatchBody(r)
		return err
	}
	for _, c := range [][2]int{{0, 1}, {0, 1024}, {131071, 1}, {130048, 1024}, {131072 - 1024, 1024}} {
		if err := parse(c[0], c[1]); err != nil {
			t.Errorf("start=%d count=%d phai hop le: %v", c[0], c[1], err)
		}
	}
	const rng = "count: phải là số nguyên trong khoảng 1..1024"
	mustErr(t, parse(0, 0), 400, rng)
	mustErr(t, parse(0, 1025), 400, rng)
	mustErr(t, parse(0, -1), 400, rng)
	// start + count: 131072 vua du, 131073 vuot.
	if err := parse(131072-5, 5); err != nil {
		t.Errorf("start+count = 131072 phai hop le: %v", err)
	}
	mustErr(t, parse(131072-5, 6), 400, "start + count không được vượt quá 131072")
	mustErr(t, parse(131072, 1), 400, "start + count không được vượt quá 131072")
	mustErr(t, parse(-1, 4), 400, "start: phải là số nguyên không âm")
	// thieu start/count (con tro nil) khong duoc coi la 0.
	r := httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf(`{"txHash":%q,"root":%q,"vcType":1,"count":4}`, tx, rootH)))
	_, _, _, _, _, err := parseRegisterBatchBody(r)
	mustErr(t, err, 400, "start: phải là số nguyên không âm")
	r = httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf(`{"txHash":%q,"root":%q,"vcType":1,"start":0}`, tx, rootH)))
	_, _, _, _, _, err = parseRegisterBatchBody(r)
	mustErr(t, err, 400, rng)
	// truong la (vd. mang cu "items") bi tu choi.
	r = httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf(`{"txHash":%q,"root":%q,"vcType":1,"start":0,"count":4,"items":[]}`, tx, rootH)))
	_, _, _, _, _, err = parseRegisterBatchBody(r)
	mustErr(t, err, 400, `unknown field "items"`)
}

func registerEnv(t *testing.T, rootView viewFn) *env {
	e := newEnv(t, v3Pkg, map[string]viewFn{
		"get_identity": identityView(t, map[string]string{
			fxIssuer1Addr: "v3-chain/view-get_identity-issuer-active.json",
			"0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c": "v3-chain/view-get_identity-issuer-cha.json",
		}),
		"get_root": rootView,
	})
	e.entity(fxIssuer1Addr, "issuer")
	e.entity("0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c", "issuer")
	return e
}

// RegisterBatch voi giao dich anchor_batch THAT (tx-anchor_batch.json: root B1, loai 1, start 0, count 4, issuer1).
func TestRegisterBatch(t *testing.T) {
	anchor := fxTxJSON(t, "v3-chain/tx-anchor_batch.json")
	hash := anchor["hash"].(string)
	body := regBody(t, hash, fxRootB1, 1, 0, 4)

	t.Run("hop le: 201, ghi vc_batches voi dai + thoi diem neo lay tu chuoi", func(t *testing.T) {
		e := registerEnv(t, fxV3(t, "v3-chain/view-get_root.json"))
		putTx(t, e.f, anchor)
		data := e.want(201, "", "POST", "/api/issuer/batches", fxIssuer1Addr, body)
		var got struct {
			Root         string
			Start, Count int
		}
		_ = json.Unmarshal(data, &got)
		if got.Root != fxRootB1 || got.Start != 0 || got.Count != 4 {
			t.Fatalf("than tra ve %s", data)
		}
		b, err := e.st.BatchByRoot(ctx(), fxRootB1)
		if err != nil || b == nil || b.IssuerAddress != fxIssuer1Addr || b.Start != 0 || b.Count != 4 || b.VCType != 1 ||
			b.AnchorTxHash != hash || b.AnchoredAt.Unix() != 1797929038 {
			t.Fatalf("hang vc_batches sai: %+v %v", b, err)
		}
		// Ghi lai cung goc => 409 va khong goi chuoi them (kiem CSDL truoc, giao dich sau).
		before := e.f.count("tx")
		e.want(409, "Gốc Merkle này đã được ghi nhận", "POST", "/api/issuer/batches", fxIssuer1Addr, body)
		if e.f.count("tx") != before {
			t.Errorf("trung goc phai bi chan truoc khi doc giao dich (tx %d -> %d)", before, e.f.count("tx"))
		}
	})
	t.Run("su kien neo lech start/count/loai/goc => 400, khong ghi", func(t *testing.T) {
		for _, c := range []struct {
			field string
			val   any
		}{
			{"count", "5"}, {"start", "1"}, {"vc_type", "2"},
			{"root", fxRootB2},
		} {
			tx := fxTxJSON(t, "v3-chain/tx-anchor_batch.json")
			eventOf(t, tx, "::VCBatchAnchoredEvent")[c.field] = c.val
			e := registerEnv(t, fxV3(t, "v3-chain/view-get_root.json"))
			putTx(t, e.f, tx)
			e.want(400, "Sự kiện neo trên chuỗi không khớp", "POST", "/api/issuer/batches", fxIssuer1Addr, body)
			if b, _ := e.st.BatchByRoot(ctx(), fxRootB1); b != nil {
				t.Errorf("%s lech: khong duoc ghi vc_batches", c.field)
			}
		}
	})
	t.Run("get_root lech => 409 (giao dich co that nhung khong phai thu sap ghi)", func(t *testing.T) {
		for name, c := range map[string]struct {
			view viewFn
			sub  string
		}{
			"start lech":  {rootTuple(true, fxIssuer1Addr, 1, "4", "4", false), "phủ chỉ số [4, 8), không phải [0, 4)"},
			"count lech":  {rootTuple(true, fxIssuer1Addr, 1, "0", "8", false), "phủ chỉ số [0, 8), không phải [0, 4)"},
			"loai lech":   {rootTuple(true, fxIssuer1Addr, 2, "0", "4", false), "có loại 2, không phải 1"},
			"issuer khac": {rootTuple(true, fxAdminAddr, 1, "0", "4", false), "thuộc về issuer khác"},
			"chua co goc": {rootTuple(false, fxIssuer1Addr, 0, "0", "0", false), "chưa có gốc Merkle này"},
			"da thu hoi":  {rootTuple(true, fxIssuer1Addr, 1, "0", "4", true), "đã bị thu hồi trên chuỗi"},
		} {
			e := registerEnv(t, c.view)
			putTx(t, e.f, anchor)
			e.want(409, c.sub, "POST", "/api/issuer/batches", fxIssuer1Addr, body)
			if b, _ := e.st.BatchByRoot(ctx(), fxRootB1); b != nil {
				t.Errorf("%s: khong duoc ghi vc_batches", name)
			}
		}
	})
	t.Run("get_root khong doc duoc => 502, khong ghi", func(t *testing.T) {
		e := registerEnv(t, fixed(500, map[string]any{"message": "boom"}))
		putTx(t, e.f, anchor)
		e.want(502, "Không đọc được", "POST", "/api/issuer/batches", fxIssuer1Addr, body)
	})
	t.Run("giao dich: nguoi gui sai, tham so lech, chua co tren chuoi => 400", func(t *testing.T) {
		e := registerEnv(t, fxV3(t, "v3-chain/view-get_root.json"))
		putTx(t, e.f, anchor)
		// issuer khac gui yeu cau voi giao dich cua issuer1
		other := "0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c"
		e.want(400, "", "POST", "/api/issuer/batches", other, body)
		// than khai count khac giao dich (4): tham so khong khop
		e.want(400, "Tham số thứ 4 của giao dịch không khớp", "POST", "/api/issuer/batches", fxIssuer1Addr, regBody(t, hash, fxRootB1, 1, 0, 5))
		e.want(400, "Tham số thứ 3 của giao dịch không khớp", "POST", "/api/issuer/batches", fxIssuer1Addr, regBody(t, hash, fxRootB1, 1, 1, 4))
		e.want(400, "Không tìm thấy giao dịch này trên chuỗi", "POST", "/api/issuer/batches", fxIssuer1Addr,
			regBody(t, "0x"+strings.Repeat("cd", 32), fxRootB1, 1, 0, 4))
	})
	t.Run("thu tu: than sai => 400 truoc khi cham chuoi/CSDL", func(t *testing.T) {
		e := registerEnv(t, fxV3(t, "v3-chain/view-get_root.json"))
		e.want(400, "count: phải là số nguyên trong khoảng 1..1024", "POST", "/api/issuer/batches", fxIssuer1Addr, regBody(t, hash, fxRootB1, 1, 0, 1025))
		e.want(400, "start + count không được vượt quá 131072", "POST", "/api/issuer/batches", fxIssuer1Addr, regBody(t, hash, fxRootB1, 1, 131069, 4))
		if e.f.count("tx") != 0 || e.f.count("get_root") != 0 {
			t.Errorf("khong duoc hoi chuoi: %v", e.f.calls)
		}
	})
	t.Run("chi issuer: holder / nguoi la => 403/401", func(t *testing.T) {
		e := registerEnv(t, fxV3(t, "v3-chain/view-get_root.json"))
		e.entity(fxHolderAddr, "holder")
		e.want(403, "Yêu cầu vai trò: issuer", "POST", "/api/issuer/batches", fxHolderAddr, body)
		e.want(401, "", "POST", "/api/issuer/batches", "", body)
	})
}

// ---- Tai phong bi ----

type uploadFx struct {
	root   string
	items  []map[string]any
	hashes []string
}

// buildUpload dung n van bang cua mot lo [start, start+n) voi bang chung Merkle THAT (merkle.BuildTree), phong bi dung
// dang assertEnvelope, vcId/inboxTag khac nhau theo prefix.
func buildUpload(t *testing.T, issuer, prefix string, start, n int) *uploadFx {
	t.Helper()
	u := &uploadFx{}
	leaves := make([]string, n)
	for i := 0; i < n; i++ {
		h := fmt.Sprintf("0x%064x", 0x1000+i+int(prefix[0])*1000)
		u.hashes = append(u.hashes, h)
		l, err := merkle.LeafOf(h)
		if err != nil {
			t.Fatal(err)
		}
		leaves[i] = l
	}
	root, proofs, err := merkle.BuildTree(leaves)
	if err != nil {
		t.Fatal(err)
	}
	u.root = root
	for i := 0; i < n; i++ {
		vcID := fmt.Sprintf("%s-vc-%04d", prefix, i)
		tag := fmt.Sprintf("0x%032x", 0xabc000+i+int(prefix[0])*100000)
		env := map[string]any{
			"v": float64(1), "alg": "A256GCM", "aad": "vnu-vc:" + vcIDHashOf(vcID), "iv": b64n(12), "ct": b64n(96),
			"recipients": []any{
				map[string]any{"kid": tag, "role": "holder", "epk": b64n(32), "iv": b64n(12), "wk": b64n(48)},
				map[string]any{"kid": issuer, "role": "issuer", "epk": b64n(32), "iv": b64n(12), "wk": b64n(48)},
			},
		}
		u.items = append(u.items, map[string]any{
			"vcId": vcID, "statusIndex": start + i, "contentHash": u.hashes[i], "proofValue": strings.Repeat("ab", 64),
			"merkleProof": proofs[i], "envelope": env, "inboxTag": tag, "ackHash": fmt.Sprintf("0x%064x", 0xdd00+i),
			"issuedAt": "2026-11-30T00:00:00Z",
		})
	}
	return u
}

func itemsJSON(items ...map[string]any) string {
	b, _ := json.Marshal(map[string]any{"items": items})
	return string(b)
}

func insertTestBatch(t *testing.T, e *env, issuer string, root string, start, count int) {
	t.Helper()
	err := e.st.InsertBatch(ctx(), &db.VCBatch{MerkleRoot: root, IssuerAddress: issuer, IssuerDID: "did:vnu:" + issuer, VCType: 1,
		Start: start, Count: count, AnchorTxHash: "0x" + strings.Repeat("ee", 32), AnchoredAt: time.Unix(1797929038, 0)})
	if err != nil {
		t.Fatal(err)
	}
}

func uploadEnv(t *testing.T) *env {
	e := newEnv(t, v3Pkg, map[string]viewFn{"get_identity": identityView(t, map[string]string{
		fxIssuer1Addr: "v3-chain/view-get_identity-issuer-active.json",
		"0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c": "v3-chain/view-get_identity-issuer-cha.json",
	})})
	e.entity(fxIssuer1Addr, "issuer")
	e.entity("0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c", "issuer")
	return e
}

func TestUploadBatchItems(t *testing.T) {
	const start, n = 10, 4
	t.Run("tai phan dau 201, tai lai CUNG muc 200 khong doi, khac => 409", func(t *testing.T) {
		e := uploadEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", start, n)
		insertTestBatch(t, e, fxIssuer1Addr, u.root, start, n)
		path := "/api/issuer/batches/" + u.root + "/items"
		d := e.want(201, "", "POST", path, fxIssuer1Addr, itemsJSON(u.items[:2]...))
		if string(d) == "" || !strings.Contains(string(d), `"inserted":2`) || !strings.Contains(string(d), `"unchanged":0`) {
			t.Fatalf("than: %s", d)
		}
		// Tai lai ca hai muc + 2 muc moi: 201 voi inserted 2, unchanged 2.
		d = e.want(201, "", "POST", path, fxIssuer1Addr, itemsJSON(u.items...))
		if !strings.Contains(string(d), `"inserted":2`) || !strings.Contains(string(d), `"unchanged":2`) {
			t.Fatalf("than: %s", d)
		}
		// Tai lai tat ca: 200 (khong co muc moi), inserted 0 unchanged n.
		d = e.want(200, "", "POST", path, fxIssuer1Addr, itemsJSON(u.items...))
		if !strings.Contains(string(d), `"inserted":0`) || !strings.Contains(string(d), fmt.Sprintf(`"unchanged":%d`, n)) {
			t.Fatalf("than: %s", d)
		}
		var cnt int
		if err := e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM credentials WHERE merkle_root=$1`, u.root).Scan(&cnt); err != nil || cnt != n {
			t.Fatalf("so hang credentials = %d (%v), mong %d (khong nhan doi)", cnt, err, n)
		}
		// Khac (goc, chi so, contentHash): vcId cu nhung gan sang chi so khac (bang chung cua chi so do) => 409.
		moved := map[string]any{}
		for k, v := range u.items[1] {
			moved[k] = v
		}
		moved["vcId"] = u.items[0]["vcId"]
		moved["inboxTag"], moved["envelope"] = u.items[0]["inboxTag"], u.items[0]["envelope"]
		e.want(409, "VC này đã được ghi nhận: "+u.items[0]["vcId"].(string), "POST", path, fxIssuer1Addr, itemsJSON(moved))
		// vcId MOI chiem chi so da dung => 409.
		dup := map[string]any{}
		for k, v := range u.items[0] {
			dup[k] = v
		}
		fresh := buildUpload(t, fxIssuer1Addr, "z", start, 1) // chi de lay vcId + phong bi hop le
		dup["vcId"], dup["envelope"], dup["inboxTag"] = fresh.items[0]["vcId"], fresh.items[0]["envelope"], fresh.items[0]["inboxTag"]
		e.want(409, fmt.Sprintf("Chỉ số trạng thái %d đã được cấp cho một văn bằng khác", start), "POST", path, fxIssuer1Addr, itemsJSON(dup))
	})
	t.Run("chi so ngoai dai cua lo => 400, khong ghi", func(t *testing.T) {
		e := uploadEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", start, n)
		insertTestBatch(t, e, fxIssuer1Addr, u.root, start, n)
		for _, idx := range []int{start - 1, start + n, 0, 131071} {
			it := map[string]any{}
			for k, v := range u.items[0] {
				it[k] = v
			}
			it["statusIndex"] = idx
			e.want(400, fmt.Sprintf("chỉ số trạng thái %d nằm ngoài dải [%d, %d) của lô", idx, start, start+n),
				"POST", "/api/issuer/batches/"+u.root+"/items", fxIssuer1Addr, itemsJSON(it))
		}
		var cnt int
		_ = e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM credentials`).Scan(&cnt)
		if cnt != 0 {
			t.Errorf("co %d hang duoc ghi", cnt)
		}
	})
	t.Run("lo cua nguoi khac / chua dang ky => 404", func(t *testing.T) {
		e := uploadEnv(t)
		other := "0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c"
		u := buildUpload(t, fxIssuer1Addr, "a", start, n)
		insertTestBatch(t, e, other, u.root, start, n) // lo cua issuer KHAC
		path := "/api/issuer/batches/" + u.root + "/items"
		e.want(404, "Không tìm thấy lô văn bằng", "POST", path, fxIssuer1Addr, itemsJSON(u.items[:1]...))
		e.want(404, "Không tìm thấy lô văn bằng", "POST", "/api/issuer/batches/"+fxRootB2+"/items", fxIssuer1Addr, itemsJSON(u.items[:1]...))
		// kiem khong: cung 404, khong lo ton tai
		e.want(404, "Không tìm thấy lô văn bằng", "POST", path+"/check", fxIssuer1Addr, itemsJSON(u.items[:1]...))
	})
	t.Run("hon 128 muc => 400 (truoc khi tra lo); 0 muc => 400; 128 muc hop le", func(t *testing.T) {
		e := uploadEnv(t)
		path := "/api/issuer/batches/" + fxRootB2 + "/items"
		fake := make([]map[string]any, 129)
		for i := range fake {
			fake[i] = map[string]any{}
		}
		e.want(400, "items: cần 1..128 văn bằng", "POST", path, fxIssuer1Addr, itemsJSON(fake...))
		e.want(400, "items: cần 1..128 văn bằng", "POST", path, fxIssuer1Addr, `{"items":[]}`)
		// 128 muc: duoc tai trong MOT yeu cau (lo 1024 chia thanh <= 8 phan).
		e2 := uploadEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "b", 0, 128)
		insertTestBatch(t, e2, fxIssuer1Addr, u.root, 0, 128)
		d := e2.want(201, "", "POST", "/api/issuer/batches/"+u.root+"/items", fxIssuer1Addr, itemsJSON(u.items...))
		if !strings.Contains(string(d), `"inserted":128`) {
			t.Fatalf("than: %s", d)
		}
	})
	t.Run("loi dau tien lam ca yeu cau that bai, khong ghi muc nao", func(t *testing.T) {
		e := uploadEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", start, n)
		insertTestBatch(t, e, fxIssuer1Addr, u.root, start, n)
		bad := map[string]any{}
		for k, v := range u.items[1] {
			bad[k] = v
		}
		bad["contentHash"] = u.hashes[0] // bang chung cua muc 1 khong dan toi la cua muc 0
		e.want(400, "lá và bằng chứng Merkle không dẫn tới gốc "+u.root, "POST", "/api/issuer/batches/"+u.root+"/items",
			fxIssuer1Addr, itemsJSON(u.items[0], bad))
		var cnt int
		_ = e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM credentials`).Scan(&cnt)
		if cnt != 0 {
			t.Errorf("tai that bai nhung co %d hang duoc ghi", cnt)
		}
	})
	t.Run("kiem kho /items/check gom loi, khong ghi", func(t *testing.T) {
		e := uploadEnv(t)
		u := buildUpload(t, fxIssuer1Addr, "a", start, n)
		insertTestBatch(t, e, fxIssuer1Addr, u.root, start, n)
		oob := map[string]any{}
		for k, v := range u.items[1] {
			oob[k] = v
		}
		oob["statusIndex"] = start + n
		d := e.want(200, "", "POST", "/api/issuer/batches/"+u.root+"/items/check", fxIssuer1Addr, itemsJSON(u.items[0], oob))
		var res struct {
			OK       bool `json:"ok"`
			New      int  `json:"new"`
			Problems []struct {
				Index   *int
				Message string
			} `json:"problems"`
		}
		_ = json.Unmarshal(d, &res)
		if res.OK || res.New != 1 || len(res.Problems) != 1 || res.Problems[0].Index == nil || *res.Problems[0].Index != 1 ||
			!strings.Contains(res.Problems[0].Message, "nằm ngoài dải") {
			t.Fatalf("check: %s", d)
		}
		var cnt int
		_ = e.st.DB.Pool.QueryRow(ctx(), `SELECT count(*) FROM credentials`).Scan(&cnt)
		if cnt != 0 {
			t.Errorf("kiem kho khong duoc ghi: %d hang", cnt)
		}
	})
}
