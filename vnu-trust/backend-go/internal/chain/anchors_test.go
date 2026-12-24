package chain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/config"
)

// Đọc lịch sử neo lô của một tài khoản (anchors.go).

const (
	anchorsPkg = "0xabababababababababababababababababababababababababababababababab"
	anchorsEv  = anchorsPkg + "::vc_anchor::VCBatchAnchoredEvent"
)

func anchorsTx(t *testing.T, events string) *Transaction {
	t.Helper()
	var tx Transaction
	if err := json.Unmarshal([]byte(`{"hash":"0x1","success":true,"events":`+events+`}`), &tx); err != nil {
		t.Fatal(err)
	}
	return &tx
}

func TestBatchAnchoredEventsLayMoiSuKienCuaGoi(t *testing.T) {
	c := New(&config.Config{ContractAddress: anchorsPkg, VerifyOnChain: true})
	root1, root2 := "0x"+strings.Repeat("01", 32), "0x"+strings.Repeat("02", 32)
	ev := func(typ, root, start, at string) string {
		return `{"type":"` + typ + `","data":{"root":"` + root + `","issuer":"0x11","vc_type":"1","start":"` + start + `","count":"2"` + at + `}}`
	}
	got, err := c.BatchAnchoredEvents(anchorsTx(t, "["+strings.Join([]string{
		ev(anchorsEv, root1, "0", `,"at":"1700000000"`),
		ev("0x99::vc_anchor::VCBatchAnchoredEvent", root1, "9", ""),
		ev(anchorsPkg+"::status_list::StatusChangedEvent", root1, "9", ""),
		ev(anchorsEv, root2, "2", ""),
	}, ",")+"]"))
	if err != nil || len(got) != 2 {
		t.Fatalf("cần đúng 2 sự kiện của gói, có %+v (%v)", got, err)
	}
	if got[0].Root != root1 || got[0].Start != 0 || got[0].At != 1700000000 || got[1].Root != root2 || got[1].Start != 2 || got[1].Count != 2 {
		t.Errorf("sai nội dung: %+v", got)
	}
	if got[1].At != 0 {
		t.Errorf("sự kiện không ghi at thì At = 0, có %d", got[1].At)
	}
	if got[0].Issuer != "0x"+strings.Repeat("0", 62)+"11" {
		t.Errorf("địa chỉ chưa chuẩn hoá: %s", got[0].Issuer)
	}
	if _, err := c.BatchAnchoredEvents(anchorsTx(t, `[{"type":"`+anchorsEv+`","data":{"root":"0x01"}}]`)); err == nil {
		t.Error("sự kiện thiếu trường phải báo lỗi, không bỏ qua im lặng")
	}
	if got, err := c.BatchAnchoredEvents(nil); got != nil || err != nil {
		t.Errorf("giao dịch nil: %v %v", got, err)
	}
}

func TestAccountSequenceVaTransactions(t *testing.T) {
	body := `{"sequence_number":"42"}`
	var last string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last = r.URL.String()
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := New(&config.Config{ContractAddress: anchorsPkg, ChainFullnode: srv.URL, VerifyOnChain: true})
	ctx, addr := context.Background(), "0x"+strings.Repeat("0", 62)+"11"
	if n, err := c.AccountSequence(ctx, "0x11"); err != nil || n != 42 || last != "/accounts/"+addr {
		t.Errorf("sequence: %d %v %s", n, err, last)
	}
	// Thân lạ không bao giờ được hiểu là 0 giao dịch / danh sách rỗng.
	for _, bad := range []string{`{}`, `[]`, `{"sequence_number":"x"}`} {
		body = bad
		if _, err := c.AccountSequence(ctx, "0x11"); err == nil {
			t.Errorf("AccountSequence với thân %s phải lỗi", bad)
		}
	}
	body = `[{"hash":"0xaa","success":true,"events":[]}]`
	txs, err := c.AccountTransactions(ctx, "0x11", 7, 25)
	if err != nil || len(txs) != 1 || txs[0].Hash != "0xaa" || last != "/accounts/"+addr+"/transactions?start=7&limit=25" {
		t.Errorf("transactions: %+v %v %s", txs, err, last)
	}
	body = `{"message":"x"}`
	if _, err := c.AccountTransactions(ctx, "0x11", 0, 25); err == nil {
		t.Error("thân không phải mảng phải lỗi")
	}
}
