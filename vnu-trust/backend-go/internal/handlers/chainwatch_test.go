package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Dò lô lạ (chainwatch.go): phép tính dải chỉ số và việc dựng cảnh báo từ lịch sử giao dịch. Không cần CSDL.

func cwBatches(pairs ...int64) []services.BatchRange {
	var out []services.BatchRange
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, services.BatchRange{Start: pairs[i], Count: pairs[i+1]})
	}
	return out
}

func cwRanges(rs []indexRange) string {
	var s []string
	for _, r := range rs {
		s = append(s, fmt.Sprintf("[%d,%d)", r.start, r.end))
	}
	return strings.Join(s, " ")
}

func TestUncoveredRanges(t *testing.T) {
	for _, c := range []struct {
		name    string
		batches []services.BatchRange // cặp start, count
		next    int64
		want    string
	}{
		{"danh sách chưa dùng", nil, 0, ""},
		{"không lô nào trong chỉ mục", nil, 5, "[0,5)"},
		{"phủ kín", cwBatches(0, 2, 2, 3), 5, ""},
		{"trống đầu", cwBatches(2, 3), 5, "[0,2)"},
		{"trống giữa", cwBatches(0, 1, 3, 2), 5, "[1,3)"},
		{"trống CUỐI (lô lạ mới nhất)", cwBatches(0, 2), 7, "[2,7)"},
		{"trống đầu, giữa, cuối; đầu vào không theo thứ tự", cwBatches(6, 1, 2, 2), 9, "[0,2) [4,6) [7,9)"},
		{"lô chồng nhau", cwBatches(0, 4, 2, 4), 8, "[6,8)"},
		{"lô nằm trong lô trước không kéo lùi mốc", cwBatches(0, 6, 1, 2), 8, "[6,8)"},
		{"lô vượt next_index", cwBatches(0, 100), 5, ""},
		{"lô bắt đầu từ next_index trở đi không sinh khoảng ngoài [0,next)", cwBatches(0, 2, 5, 1, 9, 1), 5, "[2,5)"},
	} {
		if got := cwRanges(uncoveredRanges(c.batches, c.next)); got != c.want {
			t.Errorf("%s: uncoveredRanges = %q, cần %q", c.name, got, c.want)
		}
	}
	// Không sửa thứ tự của lát đầu vào.
	in := cwBatches(6, 1, 2, 2)
	uncoveredRanges(in, 9)
	if in[0].Start != 6 {
		t.Errorf("uncoveredRanges đã đổi thứ tự lát đầu vào: %v", in)
	}
}

func TestSubtractRange(t *testing.T) {
	base := []indexRange{{0, 10}, {20, 30}}
	for _, c := range []struct {
		start, end int64
		want       string
	}{
		{3, 5, "[0,3) [5,10) [20,30)"},
		{0, 4, "[4,10) [20,30)"},
		{6, 10, "[0,6) [20,30)"},
		{0, 10, "[20,30)"},
		{8, 25, "[0,8) [25,30)"},
		{10, 20, "[0,10) [20,30)"}, // chỉ chạm biên
		{40, 50, "[0,10) [20,30)"},
		{0, 30, ""},
	} {
		if got := cwRanges(subtractRange(base, c.start, c.end)); got != c.want {
			t.Errorf("subtractRange(%d,%d) = %q, cần %q", c.start, c.end, got, c.want)
		}
	}
	if cwRanges(base) != "[0,10) [20,30)" {
		t.Errorf("subtractRange đã sửa lát đầu vào: %s", cwRanges(base))
	}
}

func TestInsideRanges(t *testing.T) {
	rs := []indexRange{{0, 4}, {4, 8}, {10, 12}}
	for _, c := range []struct {
		start, end int64
		want       bool
	}{
		{0, 4, true}, {1, 2, true}, {10, 12, true},
		{3, 5, false}, // vắt qua hai khoảng liền nhau: không phải "trọn trong MỘT khoảng"
		{8, 10, false}, {11, 13, false}, {9, 11, false},
	} {
		if got := insideRanges(rs, c.start, c.end); got != c.want {
			t.Errorf("insideRanges(%d,%d) = %v", c.start, c.end, got)
		}
	}
}

// ---------- gapAlerts trên một nút giả tối thiểu ----------

const (
	cwPkg    = "0xabababababababababababababababababababababababababababababababab"
	cwIssuer = "0x1111111111111111111111111111111111111111111111111111111111111111"
	cwOther  = "0x2222222222222222222222222222222222222222222222222222222222222222"
)

func cwRoot(n int) string { return "0x" + strings.Repeat(fmt.Sprintf("%02x", n), 32) }

func cwEvent(typ, issuer string, root int, start, count int) map[string]any {
	return map[string]any{"type": typ, "data": map[string]any{"root": cwRoot(root), "issuer": issuer, "vc_type": "1",
		"start": strconv.Itoa(start), "count": strconv.Itoa(count), "at": "1700000000"}}
}

type cwNode struct {
	txs   []map[string]any // theo sequence_number
	calls []string
}

func (n *cwNode) api(t *testing.T) *API {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.calls = append(n.calls, r.URL.Path+"?"+r.URL.RawQuery)
		if r.URL.Path == "/accounts/"+cwIssuer {
			_ = json.NewEncoder(w).Encode(map[string]string{"sequence_number": strconv.Itoa(len(n.txs))})
			return
		}
		if r.URL.Path != "/accounts/"+cwIssuer+"/transactions" {
			w.WriteHeader(404)
			return
		}
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		out := []map[string]any{}
		for i := start; i < len(n.txs) && len(out) < limit; i++ {
			out = append(out, n.txs[i])
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Config{ContractAddress: cwPkg, ChainFullnode: srv.URL, VerifyOnChain: true}
	return &API{Cfg: cfg, Chain: chain.New(cfg)}
}

func cwTx(n int, success bool, events ...map[string]any) map[string]any {
	return map[string]any{"hash": cwRoot(200 - n), "success": success, "events": events}
}

func cwDesc(alerts []services.ChainAlert) string {
	var s []string
	for _, x := range alerts {
		root, tx := "-", "-"
		if x.Root != nil {
			root = (*x.Root)[:4]
		}
		if x.TxHash != nil {
			tx = (*x.TxHash)[:4]
		}
		s = append(s, fmt.Sprintf("#%d [%d+%d] %s %s %s", x.ID, x.Start, x.Count, root, tx, x.State))
	}
	slices.Sort(s)
	return strings.Join(s, "; ")
}

const cwAnchored = cwPkg + "::vc_anchor::VCBatchAnchoredEvent"

func TestGapAlertsNhieuSuKienTrongMotGiaoDich(t *testing.T) {
	n := &cwNode{txs: []map[string]any{cwTx(1, true,
		cwEvent(cwAnchored, cwIssuer, 1, 0, 2),
		cwEvent(cwAnchored, cwIssuer, 2, 2, 3),
		cwEvent(cwPkg+"::status_list::StatusChangedEvent", cwIssuer, 9, 5, 1),
		cwEvent("0x99::vc_anchor::VCBatchAnchoredEvent", cwIssuer, 8, 5, 1), // gói khác
		cwEvent(cwAnchored, cwOther, 7, 5, 1),                               // đơn vị khác
	)}}
	got, err := n.api(t).gapAlerts(context.Background(), cwIssuer, []indexRange{{0, 5}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "#0 [0+2] 0x01 0xc7 open; #0 [2+3] 0x02 0xc7 open"
	if cwDesc(got) != want {
		t.Fatalf("một giao dịch hai lô:\n  có  %s\n  cần %s", cwDesc(got), want)
	}
	if got[0].AnchoredAt == nil || got[0].AnchoredAt.Unix() != 1700000000 {
		t.Errorf("anchoredAt = %v, cần 1700000000", got[0].AnchoredAt)
	}
}

func TestGapAlertsBoGiaoDichHongVaDeTrongGoc(t *testing.T) {
	// Giao dịch abort không được tính; phần không tìm được giao dịch vẫn thành cảnh báo (gốc trống).
	n := &cwNode{txs: []map[string]any{
		cwTx(1, false, cwEvent(cwAnchored, cwIssuer, 1, 0, 2)),
		cwTx(2, true, cwEvent(cwAnchored, cwIssuer, 2, 2, 1)),
	}}
	got, err := n.api(t).gapAlerts(context.Background(), cwIssuer, []indexRange{{0, 5}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "#0 [0+2] - - open; #0 [2+1] 0x02 0xc6 open; #0 [3+2] - - open"
	if cwDesc(got) != want {
		t.Fatalf("\n  có  %s\n  cần %s", cwDesc(got), want)
	}
}

func TestGapAlertsDungLaiHangCoGocVaCatTheoBienHangCu(t *testing.T) {
	root, hash := cwRoot(1), cwRoot(2)
	old := []services.ChainAlert{
		{ID: 1, IssuerAddress: cwIssuer, Start: 0, Count: 2, Root: &root, TxHash: &hash, State: services.AlertIndexed},
		{ID: 2, IssuerAddress: cwIssuer, Start: 4, Count: 1, State: services.AlertOpen},
	}
	n := &cwNode{}
	a := n.api(t)
	// Mọi khoảng đã có hàng kèm gốc: không gọi chuỗi; hàng indexed mà dải trống trở lại thì mở lại.
	got, err := a.gapAlerts(context.Background(), cwIssuer, []indexRange{{0, 2}}, old[:1])
	if err != nil || cwDesc(got) != "#1 [0+2] 0x01 0x02 open" || len(n.calls) != 0 {
		t.Fatalf("dùng lại hàng: %s, lời gọi %v, lỗi %v", cwDesc(got), n.calls, err)
	}
	// Phần còn lại cắt theo biên hàng cũ để giữ first_seen của từng hàng.
	got, err = a.gapAlerts(context.Background(), cwIssuer, []indexRange{{0, 8}}, old)
	if err != nil {
		t.Fatal(err)
	}
	want := "#0 [2+2] - - open; #0 [4+1] - - open; #0 [5+3] - - open; #1 [0+2] 0x01 0x02 open"
	if cwDesc(got) != want {
		t.Fatalf("\n  có  %s\n  cần %s", cwDesc(got), want)
	}
}

func TestGapAlertsPhanTrangVaTranSoTrang(t *testing.T) {
	// 60 giao dịch, lô nằm ở giao dịch cũ nhất: đi lùi từng trang 25 từ mới về cũ, đúng 3 trang rồi dừng.
	n := &cwNode{txs: []map[string]any{cwTx(1, true, cwEvent(cwAnchored, cwIssuer, 1, 0, 1))}}
	for len(n.txs) < 60 {
		n.txs = append(n.txs, cwTx(2, true))
	}
	got, err := n.api(t).gapAlerts(context.Background(), cwIssuer, []indexRange{{0, 1}}, nil)
	if err != nil || len(got) != 1 || got[0].Root == nil {
		t.Fatalf("không tìm thấy lô ở trang cũ nhất: %s %v", cwDesc(got), err)
	}
	p := "/accounts/" + cwIssuer
	want := []string{p + "?", p + "/transactions?start=35&limit=25", p + "/transactions?start=10&limit=25", p + "/transactions?start=0&limit=10"}
	if !slices.Equal(n.calls, want) {
		t.Fatalf("phân trang:\n  có  %v\n  cần %v", n.calls, want)
	}
	// Quá 8 trang: để trống gốc, không đọc tiếp.
	for len(n.txs) < 260 {
		n.txs = append(n.txs, cwTx(2, true))
	}
	n.calls = nil
	got, err = n.api(t).gapAlerts(context.Background(), cwIssuer, []indexRange{{0, 1}}, nil)
	if err != nil || cwDesc(got) != "#0 [0+1] - - open" || len(n.calls) != 1+8 {
		t.Fatalf("trần 8 trang: %s, %d lời gọi, lỗi %v", cwDesc(got), len(n.calls), err)
	}
}

func TestGapAlertsNutLoiThiBaoLoi(t *testing.T) {
	cfg := &config.Config{ContractAddress: cwPkg, ChainFullnode: "http://127.0.0.1:1", VerifyOnChain: true}
	a := &API{Cfg: cfg, Chain: chain.New(cfg)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := a.gapAlerts(ctx, cwIssuer, []indexRange{{0, 1}}, nil); err == nil {
		t.Fatalf("không đọc được chuỗi mà không báo lỗi: %s", cwDesc(got))
	}
}
