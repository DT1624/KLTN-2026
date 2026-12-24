package chain

// Task 145.35 muc 7: GetTransaction phai phan biet "fullnode chua thay giao dich" (404 that: 400 "Không tìm thấy giao dịch này
// trên chuỗi") voi "khong doc duoc chuoi" (429 / 5xx / mang: *httpx.Error 502, KHONG BAO GIO bao la khong tim thay).
// Than loi 404 chep tu fake that (helpers_test.go / v3_fixture_test.go: {"message":"Transaction not found","error_code":
// "transaction_not_found"}); than 429 la dang da dung o multisig_single_test.go. Chua co fixture 429/5xx do tu fullnode that cho
// by_hash (bao cao 145.35).

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

func TestGetTransactionDistinguishesNotFoundFromUnreadable(t *testing.T) {
	ctx := context.Background()
	fn := testContract + "::vc_anchor::anchor_batch"
	t.Run("404 that: (nil, nil) va VerifyTransactionArgs -> 400 khong tim thay", func(t *testing.T) {
		n := newFakeNode(t, 404, map[string]any{"message": "Transaction not found", "error_code": "transaction_not_found"})
		c := newTestClient(n.srv.URL, true)
		tx, err := c.GetTransaction(ctx, testTxHash)
		if tx != nil || err != nil {
			t.Fatalf("404: mong (nil, nil), nhan %+v %v", tx, err)
		}
		_, err = c.VerifyTransactionArgs(ctx, testTxHash, fn, sender64, nil)
		wantHTTPErr(t, err, 400, "Không tìm thấy giao dịch này trên chuỗi")
	})
	for name, st := range map[string]int{"429": 429, "500": 500, "502": 502, "503": 503} {
		t.Run(name+": loi Upstream 502, khong phai 'khong tim thay'", func(t *testing.T) {
			n := newFakeNode(t, st, map[string]any{"message": "Too many requests", "error_code": "web_framework_error"})
			c := newTestClient(n.srv.URL, true)
			for label, call := range map[string]func() error{
				"GetTransaction": func() error { tx, err := c.GetTransaction(ctx, testTxHash); _ = tx; return err },
				"VerifyTransactionArgs": func() error {
					_, err := c.VerifyTransactionArgs(ctx, testTxHash, fn, sender64, nil)
					return err
				},
			} {
				err := call()
				var he *httpx.Error
				if !errors.As(err, &he) {
					t.Fatalf("%s: mong *httpx.Error 502, nhan %T %v", label, err, err)
				}
				if he.Status != 502 {
					t.Errorf("%s: mã %d (%q), mong 502", label, he.Status, he.Message)
				}
				if strings.Contains(he.Message, "Không tìm thấy") {
					t.Errorf("%s: loi doc chuoi bi bao thanh 'khong tim thay': %q", label, he.Message)
				}
			}
		})
	}
	t.Run("hash sai dinh dang van 400 truoc khi goi fullnode", func(t *testing.T) {
		n := newFakeNode(t, 200, goodTx())
		_, err := newTestClient(n.srv.URL, true).GetTransaction(ctx, "0x123")
		wantHTTPErr(t, err, 400, "txHash không đúng định dạng")
		if n.calls.Load() != 0 {
			t.Errorf("da goi fullnode %d lan", n.calls.Load())
		}
	})
}
