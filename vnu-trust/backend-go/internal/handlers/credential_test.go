package handlers

import (
	"encoding/json"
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

// ---- 1. effectiveStatuses (credential.go:44-130; quyết định #5: lỗi chuỗi KHÔNG BAO GIỜ là active) ----

func TestEffectiveStatuses(t *testing.T) {
	clean := bitsHex()
	okRoot := rootView(true, issuerA, 1, "3", false)
	revRoot := rootView(true, issuerA, 1, "3", true)
	cases := []struct {
		name   string
		views  map[string]viewFn
		row    *db.Credential
		want   string
		drift  bool
		source string
	}{
		{"chain ok, bit sach => active", map[string]viewFn{"get_status_list": statusListView(clean, clean), "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "active", false, "chain"},
		{"fullnode 500 cho get_status_list => unknown (khong bao gio active)",
			map[string]viewFn{"get_status_list": fixed(500, map[string]any{"message": "boom"}), "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "unknown", false, "chain"},
		{"danh sach sai do dai => unknown", map[string]viewFn{"get_status_list": fixed(200, []any{"0x00ff"}), "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "unknown", false, "chain"},
		{"bit thu hoi (BSL: chi so 5 = 0x04 cua byte 0) => revoked, lech DB => drift",
			map[string]viewFn{"get_status_list": statusListView(bitsHex(5), clean), "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "revoked", true, "chain"},
		{"bit thu hoi o chi so khac => van active",
			map[string]viewFn{"get_status_list": statusListView(bitsHex(6), clean), "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "active", false, "chain"},
		{"bit tam ngung => suspended", map[string]viewFn{"get_status_list": statusListView(clean, bitsHex(5)), "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "suspended", true, "chain"},
		{"revoked uu tien hon suspended", map[string]viewFn{"get_status_list": statusListView(bitsHex(5), bitsHex(5)), "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "revoked", true, "chain"},
		{"goc bi thu hoi, bit sach => revoked", map[string]viewFn{"get_status_list": statusListView(clean, clean), "get_root": revRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "revoked", true, "chain"},
		{"goc khong doc duoc (500), bit sach => unknown", map[string]viewFn{"get_status_list": statusListView(clean, clean), "get_root": fixed(500, "x")},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "unknown", false, "chain"},
		{"goc khong doc duoc nhung bit thu hoi bat => van revoked (tin xau chac chan)",
			map[string]viewFn{"get_status_list": statusListView(bitsHex(5), clean), "get_root": fixed(500, "x")},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "revoked", true, "chain"},
		{"goc chua neo (exists=false) => unknown", map[string]viewFn{"get_status_list": statusListView(clean, clean), "get_root": rootView(false, issuerA, 1, "0", false)},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "unknown", false, "chain"},
		{"danh sach tam ngung 500, thu hoi sach => unknown",
			map[string]viewFn{"get_status_list": func(a []any) (int, any) {
				if a[1].(float64) == 1 {
					return 500, "x"
				}
				return 200, []any{clean}
			}, "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "active"), "unknown", false, "chain"},
		{"hang khong co merkle_root: coi goc chua thu hoi => active",
			map[string]viewFn{"get_status_list": statusListView(clean, clean)},
			cred("vc-aaaaaaaa", ip(5), nil, "active"), "active", false, "chain"},
		{"hang co status DB = suspended nhung chuoi sach => active + drift",
			map[string]viewFn{"get_status_list": statusListView(clean, clean), "get_root": okRoot},
			cred("vc-aaaaaaaa", ip(5), sp(rootH), "suspended"), "active", true, "chain"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newChainAPI(t, c.views)
			got := a.effectiveStatuses(ctx(), []*db.Credential{c.row})[c.row.VCID]
			if got.Status != c.want || got.Drift != c.drift || got.Source != c.source {
				t.Fatalf("got %+v, mong {%s %s drift=%v}", got, c.want, c.source, c.drift)
			}
		})
	}
}

func TestEffectiveStatuses_NoChainCalls(t *testing.T) {
	a, f := newChainAPI(t, map[string]viewFn{"get_status_list": fixed(500, "x"), "get_root": fixed(500, "x")})
	past := time.Now().Add(-time.Hour)
	expired := cred("vc-expired1", ip(1), sp(rootH), "active")
	expired.ExpiresAt = &past
	noIdx := cred("vc-noindex1", nil, nil, "revoked") // dữ liệu gói v1: lấy status trong DB
	out := a.effectiveStatuses(ctx(), []*db.Credential{expired, noIdx})
	if g := out["vc-expired1"]; g.Status != "expired" || g.Source != "db" {
		t.Errorf("het han: %+v", g)
	}
	if g := out["vc-noindex1"]; g.Status != "revoked" || g.Source != "db" {
		t.Errorf("khong co chi so: %+v", g)
	}
	if n := f.count("get_status_list") + f.count("get_root"); n != 0 {
		t.Errorf("khong duoc hoi chuoi, nhung da goi %d lan", n)
	}
	// Hết hạn thắng cả bit thu hồi (luật: hết hạn → thu hồi → tạm ngưng → active).
	a2, _ := newChainAPI(t, map[string]viewFn{"get_status_list": statusListView(bitsHex(1), bitsHex()), "get_root": rootView(true, issuerA, 1, "1", false)})
	if g := a2.effectiveStatuses(ctx(), []*db.Credential{expired})["vc-expired1"]; g.Status != "expired" {
		t.Errorf("het han phai thang thu hoi: %+v", g)
	}
}

func TestEffectiveStatuses_BatchesChainReads(t *testing.T) {
	clean := bitsHex()
	a, f := newChainAPI(t, map[string]viewFn{
		"get_status_list": statusListView(bitsHex(2), clean),
		"get_root":        rootView(true, issuerA, 1, "3", false),
	})
	rows := []*db.Credential{
		cred("vc-batch001", ip(1), sp(rootH), "active"),
		cred("vc-batch002", ip(2), sp(rootH), "active"),
		cred("vc-batch003", ip(3), sp(rootH), "active"),
	}
	out := a.effectiveStatuses(ctx(), rows)
	if out["vc-batch001"].Status != "active" || out["vc-batch002"].Status != "revoked" || out["vc-batch003"].Status != "active" {
		t.Fatalf("trang thai tung chi so sai: %+v", out)
	}
	// MỘT get_status_list mỗi issuer × mỗi mục đích (2), MỘT get_root mỗi gốc (1).
	if f.count("get_status_list") != 2 || f.count("get_root") != 1 {
		t.Fatalf("get_status_list=%d (mong 2), get_root=%d (mong 1)", f.count("get_status_list"), f.count("get_root"))
	}
}

func TestEffectiveStatuses_OfflineUsesDBIndex(t *testing.T) {
	a, f := newChainAPI(t, nil)
	a.Cfg.VerifyOnChain = false
	a.Chain.UseOfflineSource(nil) // chỉ bật cờ offline; nhánh này không chạm pool
	out := a.effectiveStatuses(ctx(), []*db.Credential{cred("vc-offline1", ip(1), sp(rootH), "suspended")})
	if g := out["vc-offline1"]; g.Status != "suspended" || g.Source != "db-index" {
		t.Fatalf("offline: %+v", g)
	}
	if len(f.calls) != 0 {
		t.Fatalf("offline không được gọi fullnode: %v", f.calls)
	}
}

// ---- 2. assertRootOnChain / assertAnchoredEvent (credential.go:702-753) ----

func TestAssertRootOnChain409(t *testing.T) {
	cases := []struct {
		name  string
		view  viewFn
		sub   string
		count int
		vc    int
	}{
		{"chua co goc", rootView(false, issuerA, 1, "0", false), "chưa có gốc Merkle này", 3, 1},
		{"fullnode 500 => coi la chua co, khong bao gio hop le", fixed(500, "x"), "chưa có gốc Merkle này", 3, 1},
		{"issuer khac", rootView(true, "0xb2", 1, "3", false), "thuộc về issuer khác", 3, 1},
		{"vcType khac", rootView(true, issuerA, 2, "3", false), "có loại 2, không phải 1", 3, 1},
		{"count khac", rootView(true, issuerA, 1, "4", false), "neo 4 văn bằng, không phải 3", 3, 1},
		{"da bi thu hoi", rootView(true, issuerA, 1, "3", true), "đã bị thu hồi trên chuỗi", 3, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newChainAPI(t, map[string]viewFn{"get_root": c.view})
			mustErr(t, a.assertRootOnChain(ctx(), rootH, issuerA, c.vc, c.count), 409, c.sub)
		})
	}
	t.Run("hop le (issuer dang rut gon van khop)", func(t *testing.T) {
		a, _ := newChainAPI(t, map[string]viewFn{"get_root": rootView(true, "0xa1", 1, "3", false)})
		if err := a.assertRootOnChain(ctx(), rootH, issuerA, 1, 3); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("offline bo qua", func(t *testing.T) {
		a, _ := newChainAPI(t, nil)
		a.Cfg.VerifyOnChain = false
		a.Chain.UseOfflineSource(nil)
		if err := a.assertRootOnChain(ctx(), rootH, issuerA, 1, 3); err != nil {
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

func TestAssertAnchoredEvent(t *testing.T) {
	a, _ := newChainAPI(t, nil)
	// Fullnode in địa chỉ module ở dạng RÚT GỌN (S-04).
	typ := "0xaa::vc_anchor::VCBatchAnchoredEvent"
	good := map[string]any{"root": strings.ToUpper(rootH[:2]) + rootH[2:], "issuer": "0xa1"}
	if err := a.assertAnchoredEvent(txWithEvent(t, typ, good), rootH, issuerA); err != nil {
		t.Fatalf("hop le bi tu choi: %v", err)
	}
	mustErr(t, a.assertAnchoredEvent(&chain.Transaction{}, rootH, issuerA), 400, "không phát VCBatchAnchoredEvent")
	mustErr(t, a.assertAnchoredEvent(txWithEvent(t, "0xaa::vc_anchor::Khac", good), rootH, issuerA), 400, "không phát VCBatchAnchoredEvent")
	mustErr(t, a.assertAnchoredEvent(txWithEvent(t, typ, map[string]any{"root": rootH2, "issuer": "0xa1"}), rootH, issuerA), 400, "Gốc Merkle không khớp sự kiện")
	mustErr(t, a.assertAnchoredEvent(txWithEvent(t, typ, map[string]any{"root": rootH, "issuer": "0xb2"}), rootH, issuerA), 400, "Người neo trong sự kiện")
	mustErr(t, a.assertAnchoredEvent(txWithEvent(t, typ, map[string]any{"root": rootH, "issuer": "khong-phai-dia-chi"}), rootH, issuerA), 400, "Người neo trong sự kiện")
	// Thứ tự: gốc sai được báo trước người neo sai.
	mustErr(t, a.assertAnchoredEvent(txWithEvent(t, typ, map[string]any{"root": rootH2, "issuer": "0xb2"}), rootH, issuerA), 400, "Gốc Merkle")
	// Sự kiện của gói KHÁC (địa chỉ module khác) không được tính.
	mustErr(t, a.assertAnchoredEvent(txWithEvent(t, "0xbb::vc_anchor::VCBatchAnchoredEvent", good), rootH, issuerA), 400, "không phát VCBatchAnchoredEvent")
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
	_, err := parseItems(nil)
	mustErr(t, err, 400, "items: cần 1..256 văn bằng")
	big := make([]issueItemBody, 257)
	_, err = parseItems(big) // 257 mục rỗng: PHẢI bị chặn bởi kích thước lô trước khi xét từng mục
	mustErr(t, err, 400, "items: cần 1..256 văn bằng")
	one := []issueItemBody{validBody(0)}
	if items, err := parseItems(one); err != nil || len(items) != 1 {
		t.Fatalf("lo 1 muc: %v", err)
	}
	// 256 mục hợp lệ (vcId khác nhau, chỉ số tăng).
	full := make([]issueItemBody, 256)
	for i := range full {
		b := validBody(0)
		b.VCID = "vc-full-" + strings.Repeat("0", 4) + itoa(i)
		b.StatusIndex = ip(i)
		full[i] = b
	}
	if items, err := parseItems(full); err != nil || len(items) != 256 {
		t.Fatalf("lo 256 muc: %v", err)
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

func TestAssertBatchShape(t *testing.T) {
	mk := func(idx []int, ids ...string) []*issueItem {
		out := make([]*issueItem, len(idx))
		for i, n := range idx {
			id := "vc-shape-" + itoa(i)
			if i < len(ids) {
				id = ids[i]
			}
			out[i] = &issueItem{vcID: id, statusIndex: n}
		}
		return out
	}
	if err := assertBatchShape(mk([]int{0, 1, 500})); err != nil {
		t.Fatal(err)
	}
	mustErr(t, assertBatchShape(mk([]int{1, 1})), 400, "statusIndex phải tăng nghiêm ngặt")
	mustErr(t, assertBatchShape(mk([]int{2, 1})), 400, "statusIndex phải tăng nghiêm ngặt")
	mustErr(t, assertBatchShape(mk([]int{1, 2}, "vc-trung-1", "vc-trung-1")), 400, "vcId trùng lặp")
	// Chỉ số kiểm trước vcId trùng.
	mustErr(t, assertBatchShape(mk([]int{2, 1}, "vc-trung-1", "vc-trung-1")), 400, "statusIndex phải tăng")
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

// ---- 10. parseReason (credential.go:833) ----

func TestParseReason(t *testing.T) {
	ok := []string{"ab", strings.Repeat("a", 64), strings.Repeat("é", 32), "  co dau cach  ", "\U0001F600"} // emoji = 2 đơn vị UTF-16
	for _, s := range ok {
		if _, err := parseReason(s); err != nil {
			t.Errorf("%q phai hop le: %v", s, err)
		}
	}
	if r, _ := parseReason("  xin chao  "); r != "xin chao" {
		t.Errorf("phai trim, nhan %q", r)
	}
	for _, s := range []string{"", " a ", "a"} {
		_, err := parseReason(s)
		mustErr(t, err, 400, "tối thiểu 2 ký tự")
	}
	// Move E_REASON_TOO_LONG: > 64 BYTE. 33 chữ "é" = 66 byte (33 rune) bị chặn; 65 byte ASCII cũng vậy.
	for _, s := range []string{strings.Repeat("a", 65), strings.Repeat("é", 33)} {
		_, err := parseReason(s)
		mustErr(t, err, 400, "tối đa 64 byte")
	}
}
