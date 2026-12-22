package handlers

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/merkle"
)

const (
	issuerA = "0x00000000000000000000000000000000000000000000000000000000000000a1"
	rootH   = "0x1111111111111111111111111111111111111111111111111111111111111111"
	rootH2  = "0x2222222222222222222222222222222222222222222222222222222222222222"
)

func ip(n int) *int       { return &n }
func sp(s string) *string { return &s }

func cred(id string, idx *int, root *string, status string) *db.Credential {
	return &db.Credential{VCID: id, IssuerAddress: issuerA, StatusIndex: idx, MerkleRoot: root, Status: status}
}

// ---- 1. effectiveStatuses (credential.go; quyet dinh #5: loi chuoi KHONG BAO GIO la active) ----
// Doi ky vong (v3): trang thai doc bang MOT get_batch_status cho <= 64 lo (ban ghi lo + tam giu + lat bit chi phu
// dai cua lo), khong con get_status_list + get_root rieng. Du lieu la JSON THAT cua fixture v3-chain:
// goc B1 [0,4): revoked_bits 0xb0 (chi so 0,2,3), suspended 0x40 (chi so 1), held=true;
// goc B2 [4,7): sach; goc B5 [8,10): revoked=true, bits 0xc0; goc la: exists=false.

// batchStatusFx tra get_batch_status DUNG THU TU goc duoc hoi (nhu fullnode that), moi ban ghi chep tu fixture
// (thu tu fixture: B1, B2, B5, goc la). Goc ngoai bon goc nay => ban ghi "khong ton tai".
func batchStatusFx(t *testing.T) map[string]viewFn {
	full := fxV3(t, "v3-chain/view-get_batch_status-thu-hoi-tam-ngung-tam-giu-va-goc-la.json")
	_, body := full(nil)
	recs := body.([]any)[0].([]any)
	byRoot := map[string]any{fxRootB1: recs[0], fxRootB2: recs[1], fxRootB5: recs[2], fxRootNone: recs[3]}
	return map[string]viewFn{"get_batch_status": func(args []any) (int, any) {
		req := args[0].([]any)
		out := make([]any, len(req))
		for i, r := range req {
			rec, ok := byRoot[r.(string)]
			if !ok {
				rec = recs[3]
			}
			out[i] = rec
		}
		return 200, []any{out}
	}}
}

func TestEffectiveStatuses(t *testing.T) {
	issuer := fxIssuer1Addr
	vc := func(id string, idx int, root string, status string) *db.Credential {
		c := cred(id, ip(idx), sp(root), status)
		c.IssuerAddress = issuer
		return c
	}
	cases := []struct {
		name   string
		row    *db.Credential
		want   string
		drift  bool
		held   bool
		source string
	}{
		// B1 dang tam giu goc: moi chi so trong dai (ke ca bit sach) la suspended + held; bit thu hoi van thang? Khong:
		// luat chainEffective: thu hoi (lo/bit) -> tam giu -> bit tam ngung -> active. Chi so 0 co bit thu hoi => revoked.
		{"bit thu hoi (chi so 0 cua B1) => revoked, lech DB => drift", vc("vc-aaaaaaaa", 0, fxRootB1, "active"), "revoked", true, false, "chain"},
		{"B1 chi so 1: lo tam giu goc => suspended + held (khong drift vi held)", vc("vc-aaaaaaaa", 1, fxRootB1, "active"), "suspended", false, true, "chain"},
		{"B1 chi so 3 (thu hoi) => revoked", vc("vc-aaaaaaaa", 3, fxRootB1, "revoked"), "revoked", false, false, "chain"},
		{"B2 chi so 5 (lo sach) => active", vc("vc-aaaaaaaa", 5, fxRootB2, "active"), "active", false, false, "chain"},
		{"B2 co DB suspended nhung chuoi sach => active + drift", vc("vc-aaaaaaaa", 5, fxRootB2, "suspended"), "active", true, false, "chain"},
		{"B5 goc da thu hoi (bits 0xc0) => revoked ca chi so khong co bit", vc("vc-aaaaaaaa", 9, fxRootB5, "active"), "revoked", true, false, "chain"},
		{"goc khong ton tai tren chuoi => unknown (khong bao gio active)", vc("vc-aaaaaaaa", 5, fxRootNone, "active"), "unknown", false, false, "chain"},
		{"chi so ngoai dai cua lo (B2 la [4,7), chi so 7) => unknown", vc("vc-aaaaaaaa", 7, fxRootB2, "active"), "unknown", false, false, "chain"},
		{"chi so ngoai dai cua lo (B2, chi so 3) => unknown", vc("vc-aaaaaaaa", 3, fxRootB2, "active"), "unknown", false, false, "chain"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newChainAPI(t, batchStatusFx(t))
			got := a.effectiveStatuses(ctx(), []*db.Credential{c.row})[c.row.VCID]
			if got.Status != c.want || got.Drift != c.drift || got.Held != c.held || got.Source != c.source {
				t.Fatalf("got %+v, mong {%s %s drift=%v held=%v}", got, c.want, c.source, c.drift, c.held)
			}
		})
	}
	// Fixture khong khop yeu cau (fullnode tra 4 ban ghi cho 1 goc): khong bao gio tin => unknown.
	t.Run("fullnode 500 => unknown (khong bao gio active)", func(t *testing.T) {
		a, _ := newChainAPI(t, map[string]viewFn{"get_batch_status": fixed(500, map[string]any{"message": "boom"})})
		row := vc("vc-aaaaaaaa", 5, fxRootB2, "active")
		if got := a.effectiveStatuses(ctx(), []*db.Credential{row})[row.VCID]; got.Status != "unknown" || got.Drift {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("hang khong co merkle_root: lay trang thai DB, khong hoi chuoi", func(t *testing.T) {
		a, f := newChainAPI(t, nil)
		row := cred("vc-aaaaaaaa", ip(5), nil, "revoked")
		if got := a.effectiveStatuses(ctx(), []*db.Credential{row})[row.VCID]; got.Status != "revoked" || got.Source != "db" {
			t.Fatalf("got %+v", got)
		}
		if f.count("get_batch_status") != 0 {
			t.Fatal("khong duoc hoi chuoi")
		}
	})
}

func TestEffectiveStatuses_NoChainCalls(t *testing.T) {
	a, f := newChainAPI(t, map[string]viewFn{"get_batch_status": fixed(500, "x")})
	past := time.Now().Add(-time.Hour)
	expired := cred("vc-expired1", ip(1), sp(rootH), "active")
	expired.ExpiresAt = &past
	noIdx := cred("vc-noindex1", nil, nil, "revoked")
	out := a.effectiveStatuses(ctx(), []*db.Credential{expired, noIdx})
	if g := out["vc-expired1"]; g.Status != "expired" || g.Source != "db" {
		t.Errorf("het han: %+v", g)
	}
	if g := out["vc-noindex1"]; g.Status != "revoked" || g.Source != "db" {
		t.Errorf("khong co chi so: %+v", g)
	}
	if n := f.count("get_batch_status"); n != 0 {
		t.Errorf("khong duoc hoi chuoi, nhung da goi %d lan", n)
	}
	// Het han thang ca bit thu hoi (luat: het han -> thu hoi -> tam ngung -> active).
	a2, _ := newChainAPI(t, batchStatusFx(t))
	e2 := cred("vc-expired2", ip(0), sp(fxRootB1), "active")
	e2.ExpiresAt = &past
	if g := a2.effectiveStatuses(ctx(), []*db.Credential{e2})["vc-expired2"]; g.Status != "expired" {
		t.Errorf("het han phai thang thu hoi: %+v", g)
	}
}

// Ca DEM loi goi (bai hoc #34): danh sach nhieu van bang -> get_batch_status MOT lan moi <= 64 goc DISTINCT,
// khong tang theo so van bang; nhieu van bang cung goc chi tinh mot lan.
func TestEffectiveStatuses_BatchesChainReads(t *testing.T) {
	a, f := newChainAPI(t, batchStatusFx(t))
	// 3 van bang cung goc B2 + 1 van bang goc B1: 1 loi goi (2 goc).
	rows := []*db.Credential{
		cred("vc-batch001", ip(4), sp(fxRootB2), "active"),
		cred("vc-batch002", ip(5), sp(fxRootB2), "active"),
		cred("vc-batch003", ip(6), sp(fxRootB2), "active"),
		cred("vc-batch004", ip(0), sp(fxRootB1), "active"),
	}
	out := a.effectiveStatuses(ctx(), rows)
	if out["vc-batch001"].Status != "active" || out["vc-batch003"].Status != "active" || out["vc-batch004"].Status != "revoked" {
		t.Fatalf("trang thai tung chi so sai: %+v", out)
	}
	if f.count("get_batch_status") != 1 {
		t.Fatalf("get_batch_status=%d, mong 1", f.count("get_batch_status"))
	}
	for _, old := range []string{"get_status_list", "get_root"} {
		if f.count(old) != 0 {
			t.Errorf("khong con goi %s", old)
		}
	}
}

// 130 goc distinct => ceil(130/64) = 3 loi goi (khong 130). Fullnode gia tra cung so ban ghi voi so goc hoi.
func TestEffectiveStatuses_ChunksOf64(t *testing.T) {
	roots := make([]string, 130)
	rows := make([]*db.Credential, 130)
	for i := range roots {
		roots[i] = "0x" + strings.Repeat("0", 60) + fmt.Sprintf("%04x", i+1)
		rows[i] = cred(fmt.Sprintf("vc-chunk%04d", i), ip(0), sp(roots[i]), "active")
	}
	a, f := newChainAPI(t, map[string]viewFn{"get_batch_status": func(args []any) (int, any) {
		req := args[0].([]any)
		out := make([]any, len(req))
		for i := range req {
			out[i] = map[string]any{"anchored_at": "1", "count": "8", "exists": true, "held": false, "held_at": "0", "held_by": "0x0",
				"held_reason": 0, "issuer": issuerA, "reason_code": 0, "revoked": false, "revoked_at": "0", "revoked_bits": "0x00",
				"revoked_by": "0x0", "start": "0", "suspended_bits": "0x00", "vc_type": "1"}
		}
		return 200, []any{out}
	}})
	got := a.effectiveStatuses(ctx(), rows)
	if f.count("get_batch_status") != 3 {
		t.Fatalf("get_batch_status=%d, mong 3 (130 goc / 64)", f.count("get_batch_status"))
	}
	if got["vc-chunk0000"].Status != "active" || got["vc-chunk0129"].Status != "active" {
		t.Fatalf("trang thai: %+v %+v", got["vc-chunk0000"], got["vc-chunk0129"])
	}
}

func TestEffectiveStatuses_OfflineUsesDBIndex(t *testing.T) {
	a, f := newChainAPI(t, nil)
	a.Cfg.VerifyOnChain = false
	a.Chain.UseOfflineSource(nil) // chi bat co offline; nhanh nay khong cham pool
	out := a.effectiveStatuses(ctx(), []*db.Credential{cred("vc-offline1", ip(1), sp(rootH), "suspended")})
	if g := out["vc-offline1"]; g.Status != "suspended" || g.Source != "db-index" {
		t.Fatalf("offline: %+v", g)
	}
	if len(f.calls) != 0 {
		t.Fatalf("offline không được gọi fullnode: %v", f.calls)
	}
}

// ---- 2. assertRootOnChain (batch.go): get_root khop lo [start, start+count) ----
// Doi ky vong: them tham so start; thong diep "neo N van bang" thanh "phu chi so [a, b)"; ca assertAnchoredEvent
// chuyen sang chain.BatchAnchoredEvent.Check (kiem bang giao dich that o chain/v3_fixture_test.go) va duoc
// kiem lai o TestRegisterBatchEventChecks ben duoi.

// get_root v3 tra tuple 10 phan tu (fixture view-get_root.json, goc B1): [ton tai, issuer, vcType, start, count,
// anchoredAt, revoked, revokedAt, revokedBy, reasonCode]; u64 la chuoi, u8 la so.
func rootTuple(exists bool, issuer string, vcType int, start, count string, revoked bool) viewFn {
	return fixed(200, []any{exists, issuer, vcType, start, count, "1797929038", revoked, "0", "0x0", 0})
}

func TestAssertRootOnChain409(t *testing.T) {
	cases := []struct {
		name  string
		view  viewFn
		sub   string
		code  int
		start int
		count int
		vc    int
	}{
		{"chua co goc", rootTuple(false, fxIssuer1Addr, 0, "0", "0", false), "chưa có gốc Merkle này", 409, 0, 4, 1},
		{"issuer khac", rootTuple(true, fxAdminAddr, 1, "0", "4", false), "thuộc về issuer khác", 409, 0, 4, 1},
		{"vcType khac", rootTuple(true, fxIssuer1Addr, 2, "0", "4", false), "có loại 2, không phải 1", 409, 0, 4, 1},
		{"start lech", rootTuple(true, fxIssuer1Addr, 1, "4", "4", false), "phủ chỉ số [4, 8), không phải [0, 4)", 409, 0, 4, 1},
		{"count lech", rootTuple(true, fxIssuer1Addr, 1, "0", "5", false), "phủ chỉ số [0, 5), không phải [0, 4)", 409, 0, 4, 1},
		{"da bi thu hoi", rootTuple(true, fxIssuer1Addr, 1, "0", "4", true), "đã bị thu hồi trên chuỗi", 409, 0, 4, 1},
		// Khong doc duoc chuoi => 502, KHONG bao gio coi la hop le (v3: GetRootStrict, khong con "coi la chua co").
		{"fullnode 500 => 502", fixed(500, map[string]any{"message": "boom"}), "Không đọc được", 502, 0, 4, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newChainAPI(t, map[string]viewFn{"get_root": c.view})
			_, err := a.assertRootOnChain(ctx(), fxRootB1, fxIssuer1Addr, c.vc, c.start, c.count)
			mustErr(t, err, c.code, c.sub)
		})
	}
	t.Run("hop le: dung fixture view-get_root (B1: issuer1, loai 1, [0,4)), tra anchoredAt tren chuoi", func(t *testing.T) {
		a, _ := newChainAPI(t, map[string]viewFn{"get_root": fxV3(t, "v3-chain/view-get_root.json")})
		at, err := a.assertRootOnChain(ctx(), fxRootB1, fxIssuer1Addr, 1, 0, 4)
		if err != nil {
			t.Fatal(err)
		}
		if at.Unix() != 1797929038 {
			t.Fatalf("anchoredAt = %d, mong 1797929038 (chep tu fixture)", at.Unix())
		}
	})
	t.Run("hop le (issuer dang rut gon van khop)", func(t *testing.T) {
		a, _ := newChainAPI(t, map[string]viewFn{"get_root": rootTuple(true, "0xa1", 1, "0", "4", false)})
		if _, err := a.assertRootOnChain(ctx(), rootH, issuerA, 1, 0, 4); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("offline bo qua", func(t *testing.T) {
		a, _ := newChainAPI(t, nil)
		a.Cfg.VerifyOnChain = false
		a.Chain.UseOfflineSource(nil)
		if _, err := a.assertRootOnChain(ctx(), rootH, issuerA, 1, 0, 3); err != nil {
			t.Fatal(err)
		}
	})
}

func txWithEvent(t *testing.T, typ string, data map[string]any) *chain.Transaction {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"events": []any{map[string]any{"type": typ, "data": data}}})
	var tx chain.Transaction
	if err := json.Unmarshal(raw, &tx); err != nil {
		t.Fatal(err)
	}
	return &tx
}

// Su kien neo (thay assertAnchoredEvent): doc bang chain.BatchAnchoredEvent + Check - sai gốc/đơn vị/loại/start/count => 400.
// Du lieu su kien dung dang that (u64 la chuoi; dia chi bo so 0 dau); su kien that tu giao dich that duoc kiem o chain/.
func TestBatchAnchoredEventCheck(t *testing.T) {
	a, _ := newChainAPI(t, nil)
	typ := testContract + "::vc_anchor::VCBatchAnchoredEvent"
	ev := func(m map[string]any) map[string]any {
		out := map[string]any{"root": rootH, "issuer": "0xa1", "vc_type": float64(1), "start": "4", "count": "3"}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	const mismatch = "Sự kiện neo trên chuỗi không khớp"
	check := func(m map[string]any, root string, vcType, start, count int64) error {
		e, err := a.Chain.BatchAnchoredEvent(txWithEvent(t, typ, ev(m)))
		if err != nil {
			return err
		}
		return e.Check(root, issuerA, vcType, start, count)
	}
	if err := check(nil, strings.ToUpper(rootH[:2])+rootH[2:], 1, 4, 3); err != nil {
		t.Fatalf("hop le bi tu choi: %v", err)
	}
	mustErr(t, check(map[string]any{"root": rootH2}, rootH, 1, 4, 3), 400, mismatch)
	mustErr(t, check(map[string]any{"issuer": "0xb2"}, rootH, 1, 4, 3), 400, mismatch)
	mustErr(t, check(map[string]any{"vc_type": float64(2)}, rootH, 1, 4, 3), 400, mismatch)
	mustErr(t, check(map[string]any{"start": "5"}, rootH, 1, 4, 3), 400, mismatch)
	mustErr(t, check(map[string]any{"count": "4"}, rootH, 1, 4, 3), 400, mismatch)
	// Giao dich khong phat su kien neo => 400 ro rang.
	_, err := a.Chain.BatchAnchoredEvent(&chain.Transaction{})
	mustErr(t, err, 400, "không phát sự kiện")
	// Su kien cua goi KHAC khong duoc tinh.
	_, err = a.Chain.BatchAnchoredEvent(txWithEvent(t, "0xbb::vc_anchor::VCBatchAnchoredEvent", ev(nil)))
	mustErr(t, err, 400, "không phát sự kiện")
}

// ---- 3. parseItem / parseItems / parseHead / assertBatchShape / itemMerkleError / itemExpiryError ----

func validBody(i int) issueItemBody {
	proof := []string{}
	return issueItemBody{
		VCID:        "vc-valid-" + string(rune('a'+i)) + "0001",
		StatusIndex: ip(i),
		ContentHash: rootH,
		ProofValue:  strings.Repeat("ab", 64),
		MerkleProof: &proof,
		Envelope:    map[string]any{"v": float64(1)},
		InboxTag:    "0x" + strings.Repeat("ab", 16),
		AckHash:     "0x" + strings.Repeat("cd", 32),
		IssuedAt:    "2026-11-30T00:00:00Z",
	}
}

func TestParseItem(t *testing.T) {
	ok := func(mod func(*issueItemBody)) *issueItemBody { b := validBody(0); mod(&b); return &b }
	if _, err := parseItem(ok(func(*issueItemBody) {}), "items[0]."); err != nil {
		t.Fatalf("hop le bi tu choi: %v", err)
	}
	// Biên chỉ số: 0..131071 (status_list.move LIST_SIZE = 131072).
	for _, n := range []int{0, 131071} {
		if _, err := parseItem(ok(func(b *issueItemBody) { b.StatusIndex = ip(n) }), ""); err != nil {
			t.Errorf("statusIndex %d phai hop le: %v", n, err)
		}
	}
	for _, n := range []int{-1, 131072} {
		_, err := parseItem(ok(func(b *issueItemBody) { b.StatusIndex = ip(n) }), "items[0].")
		mustErr(t, err, 400, "items[0].statusIndex: phải là số nguyên trong khoảng 0..131071")
	}
	_, err := parseItem(ok(func(b *issueItemBody) { b.StatusIndex = nil }), "")
	mustErr(t, err, 400, "statusIndex: bắt buộc")
	// vcId 8..200 ký tự (đếm rune, sau trim).
	_, err = parseItem(ok(func(b *issueItemBody) { b.VCID = "  short  " }), "")
	mustErr(t, err, 400, "vcId: phải dài 8..200")
	_, err = parseItem(ok(func(b *issueItemBody) { b.VCID = strings.Repeat("x", 201) }), "")
	mustErr(t, err, 400, "vcId: phải dài 8..200")
	if _, err = parseItem(ok(func(b *issueItemBody) { b.VCID = strings.Repeat("x", 200) }), ""); err != nil {
		t.Errorf("200 ky tu phai hop le: %v", err)
	}
	// Bằng chứng Merkle ≤ 20 phần tử (chain.MaxMerkleProof).
	mk := func(n int) *[]string {
		p := make([]string, n)
		for i := range p {
			p[i] = rootH
		}
		return &p
	}
	if _, err = parseItem(ok(func(b *issueItemBody) { b.MerkleProof = mk(20) }), ""); err != nil {
		t.Errorf("proof 20 phai hop le: %v", err)
	}
	_, err = parseItem(ok(func(b *issueItemBody) { b.MerkleProof = mk(21) }), "")
	mustErr(t, err, 400, "merkleProof: tối đa 20 phần tử")
	_, err = parseItem(ok(func(b *issueItemBody) { b.MerkleProof = nil }), "")
	mustErr(t, err, 400, "merkleProof: bắt buộc")
	_, err = parseItem(ok(func(b *issueItemBody) { p := []string{"0x12"}; b.MerkleProof = &p }), "")
	mustErr(t, err, 400, "merkleProof: hash phải là 32 byte")
	_, err = parseItem(ok(func(b *issueItemBody) { b.ProofValue = "ngan" }), "")
	mustErr(t, err, 400, "proofValue: chữ ký quá ngắn")
	_, err = parseItem(ok(func(b *issueItemBody) { b.Envelope = nil }), "")
	mustErr(t, err, 400, "envelope: bắt buộc")
	_, err = parseItem(ok(func(b *issueItemBody) { b.InboxTag = "0xAB" }), "")
	mustErr(t, err, 400, "inboxTag: phải là 0x + 32 ký tự hex chữ thường")
	_, err = parseItem(ok(func(b *issueItemBody) { b.AckHash = "0x12" }), "")
	mustErr(t, err, 400, "ackHash: phải là 0x + 64 ký tự hex chữ thường")
	// Thời điểm: ISO 8601 kết thúc Z, KHÔNG nhận offset (M-4).
	_, err = parseItem(ok(func(b *issueItemBody) { b.IssuedAt = "2026-11-30T07:00:00+07:00" }), "")
	mustErr(t, err, 400, "issuedAt: phải theo định dạng ISO 8601 kết thúc bằng Z")
	_, err = parseItem(ok(func(b *issueItemBody) { b.ExpiresAt = sp("2026-12-30T07:00:00+07:00") }), "")
	mustErr(t, err, 400, "expiresAt: phải theo định dạng ISO 8601 kết thúc bằng Z")
	// Thứ tự kiểm (rẻ trước): statusIndex sai + vcId sai ⇒ báo vcId trước; statusIndex trước contentHash.
	_, err = parseItem(ok(func(b *issueItemBody) { b.VCID = "x"; b.StatusIndex = ip(-5) }), "")
	mustErr(t, err, 400, "vcId")
	_, err = parseItem(ok(func(b *issueItemBody) { b.StatusIndex = ip(-5); b.ContentHash = "bad" }), "")
	mustErr(t, err, 400, "statusIndex")
	_, err = parseItem(ok(func(b *issueItemBody) { b.ContentHash = "bad"; b.ProofValue = "x" }), "")
	mustErr(t, err, 400, "contentHash")
	_, err = parseItem(ok(func(b *issueItemBody) { b.ProofValue = "x"; b.MerkleProof = nil }), "")
	mustErr(t, err, 400, "proofValue")
}

func TestParseItems_BatchSize(t *testing.T) {
	// Doi ky vong (v3): moi phan tai <= 128 muc (chain.MaxItemsPerUpload, THIET-KE-V3 muc 4.4), khong con 256.
	_, err := parseItems(nil)
	mustErr(t, err, 400, "items: cần 1..128 văn bằng")
	big := make([]issueItemBody, 129)
	_, err = parseItems(big) // 129 muc rong: PHAI bi chan boi kich thuoc phan truoc khi xet tung muc
	mustErr(t, err, 400, "items: cần 1..128 văn bằng")
	one := []issueItemBody{validBody(0)}
	if items, err := parseItems(one); err != nil || len(items) != 1 {
		t.Fatalf("lo 1 muc: %v", err)
	}
	// 128 mục hợp lệ (vcId khác nhau, chỉ số tăng).
	full := make([]issueItemBody, 128)
	for i := range full {
		b := validBody(0)
		b.VCID = "vc-full-" + strings.Repeat("0", 4) + itoa(i)
		b.StatusIndex = ip(i)
		full[i] = b
	}
	if items, err := parseItems(full); err != nil || len(items) != 128 {
		t.Fatalf("phan 128 muc: %v", err)
	}
	// Thông điệp lỗi của mục thứ i mang tiền tố items[i].
	bad := []issueItemBody{validBody(0), validBody(1)}
	bad[1].StatusIndex = ip(131072)
	_, err = parseItems(bad)
	mustErr(t, err, 400, "items[1].statusIndex")
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestParseHead(t *testing.T) {
	tx := "0x" + strings.Repeat("ab", 32)
	if _, r, v, err := parseHead(tx, rootH, 2); err != nil || r != rootH || v != 2 {
		t.Fatalf("hop le: %v %s %d", err, r, v)
	}
	_, _, _, err := parseHead("0x12", rootH, 1)
	mustErr(t, err, 400, "txHash")
	_, _, _, err = parseHead(tx, "0x12", 1)
	mustErr(t, err, 400, "root: hash phải là 32 byte")
	_, _, _, err = parseHead(tx, rootH, 99)
	mustErr(t, err, 400, "vcType")
	// txHash được kiểm trước root; root trước vcType.
	_, _, _, err = parseHead("bad", "bad", 99)
	mustErr(t, err, 400, "txHash")
	_, _, _, err = parseHead(tx, "bad", 99)
	mustErr(t, err, 400, "root")
}

func TestItemMerkleAndExpiryErrors(t *testing.T) {
	// Lô hai lá dựng bằng merkle.BuildTree (độc lập với VerifyProof dùng trong handler).
	h1 := "0x" + strings.Repeat("01", 32)
	h2 := "0x" + strings.Repeat("02", 32)
	l1, _ := merkle.LeafOf(h1)
	l2, _ := merkle.LeafOf(h2)
	root, proofs, err := merkle.BuildTree([]string{l1, l2})
	if err != nil {
		t.Fatal(err)
	}
	it := &issueItem{vcID: "vc-merkle-1", contentHash: h1, merkleProof: proofs[0]}
	if err := itemMerkleError(0, it, root); err != nil {
		t.Fatalf("hop le: %v", err)
	}
	it2 := &issueItem{vcID: "vc-merkle-1", contentHash: h2, merkleProof: proofs[0]} // proof của lá khác
	mustErr(t, itemMerkleError(3, it2, root), 400, "items[3] (vc-merkle-1): lá và bằng chứng Merkle không dẫn tới gốc "+root)
	mustErr(t, itemMerkleError(0, &issueItem{vcID: "vc-merkle-1", contentHash: "bad"}, root), 400, "không dẫn tới gốc")

	t0 := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	exp := func(d time.Duration) *time.Time { x := t0.Add(d); return &x }
	if err := itemExpiryError(&issueItem{issuedAt: t0}); err != nil {
		t.Fatalf("khong han: %v", err)
	}
	if err := itemExpiryError(&issueItem{issuedAt: t0, expiresAt: exp(time.Millisecond)}); err != nil {
		t.Fatalf("het han sau 1ms phai hop le: %v", err)
	}
	for _, d := range []time.Duration{0, -time.Second} { // expiresAt <= issuedAt bị từ chối
		mustErr(t, itemExpiryError(&issueItem{issuedAt: t0, expiresAt: exp(d)}), 400, "Thời điểm hết hạn phải sau thời điểm cấp")
	}
}
