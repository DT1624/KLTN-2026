package chain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Hình dạng view theo contracts-v2/sources/key_history.move; hai thông điệp "thiếu" chép nguyên từ
// fullnode thật (frontend/tests/support/real-fullnode-errors.ts).
const (
	moduleMissing = `{"message":"Module ModuleId { address: 9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630, name: Identifier(\"key_history\") } can't be found","error_code":"invalid_input","vm_error_code":null}`
	funcMissing   = `{"message":"could not find entry function by 0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630::key_history::get_current_key","error_code":"invalid_input","vm_error_code":null}`
)

var (
	pkA   = "0x" + strings.Repeat("a1", 32)
	authA = "0x" + strings.Repeat("b2", 32)
)

// keyServer đếm lời gọi và trả lần lượt các cặp (mã, thân); hết thì lặp cặp cuối.
func keyServer(t *testing.T, n *int, replies ...[2]any) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r := replies[min(*n, len(replies)-1)]
		*n++
		w.WriteHeader(r[0].(int))
		_, _ = w.Write([]byte(r[1].(string)))
	}))
	t.Cleanup(srv.Close)
	return newTestClient(srv.URL, true)
}

func TestGetCurrentKey(t *testing.T) {
	n := 0
	c := keyServer(t, &n, [2]any{200, `[1,"` + pkA + `","` + authA + `"]`})
	k, err := c.GetCurrentKey(context.Background(), "0x1")
	if err != nil || k == nil || k.State != 1 || k.PublicKey != pkA || k.AuthKey != authA {
		t.Fatalf("%+v %v", k, err)
	}
	for _, bad := range []string{`[]`, `[1,"0x"]`, `{"a":1}`, `[1,"0x","0x12"]`, `["x","0x","` + authA + `"]`} {
		n = 0
		if k, err := keyServer(t, &n, [2]any{200, bad}).GetCurrentKey(context.Background(), "0x1"); err == nil || k != nil {
			t.Errorf("phản hồi %s phải là lỗi, nhận %+v", bad, k)
		}
	}
}

// DOI KY VONG theo THIET-KE-V3 (muc 9, "bo nhanh goi cu"): goi v3 luon co key_history, nen thong diep
// "thieu module/ham" cua fullnode khong con la "goi cu => nil, nil" ma la 502 nhu moi loi khac, va KHONG
// duoc nho (moi lan goi deu hoi lai chuoi). Hai chuoi loi van la ban chep tu fullnode that.
func TestKeyView_MissingModuleIsNow502AndNotRemembered(t *testing.T) {
	for _, body := range []string{moduleMissing, funcMissing} {
		n := 0
		c := keyServer(t, &n, [2]any{400, body})
		for i := 1; i <= 3; i++ {
			k, err := c.GetCurrentKey(context.Background(), "0x1")
			if k != nil || err == nil || !strings.Contains(err.Error(), msgKeyUnreadable) {
				t.Fatalf("thieu module phai la 502 %q; nhan %+v %v", msgKeyUnreadable, k, err)
			}
			if n != i {
				t.Fatalf("lan %d: %d loi goi, moi lan phai hoi lai chuoi", i, n)
			}
		}
	}
}

func TestKeyView_OtherErrorsAreNotMissing(t *testing.T) {
	for _, r := range [][2]any{
		{400, `{"message":"Move abort in 0x1::key_history: 0x7e4"}`},
		{404, `{"message":"account not found"}`},
		{500, `{"message":"loi he thong"}`},
		{200, `khong phai json`},
	} {
		n := 0
		c := keyServer(t, &n, r)
		if k, err := c.GetCurrentKey(context.Background(), "0x1"); err == nil || k != nil {
			t.Errorf("%v phải là lỗi, nhận %+v", r, k)
		}
		before := n
		if _, err := c.GetCurrentKey(context.Background(), "0x1"); err == nil || n == before {
			t.Errorf("%v: lỗi tạm thời không được nhớ", r)
		}
	}
}

func TestGetKeyHistory(t *testing.T) {
	n := 0
	body := `[[{"public_key":"` + pkA + `","from":"0","to":"1700000000","exact":true},{"public_key":"0x02","from":"1700000000","to":"0","exact":false}]]`
	h, err := keyServer(t, &n, [2]any{200, body}).GetKeyHistory(context.Background(), "0x1")
	want := []KeyPeriod{{pkA, 0, 1700000000, true}, {"0x02", 1700000000, 0, false}}
	if err != nil || len(h) != 2 || h[0] != want[0] || h[1] != want[1] {
		t.Fatalf("%+v %v", h, err)
	}
	n = 0
	if h, err := keyServer(t, &n, [2]any{200, `[[]]`}).GetKeyHistory(context.Background(), "0x1"); err != nil || h != nil {
		t.Errorf("chưa có lịch sử: %+v %v", h, err)
	}
	n = 0
	if _, err := keyServer(t, &n, [2]any{200, `[[{"public_key":"0x1","from":"x","to":"0","exact":true}]]`}).GetKeyHistory(context.Background(), "0x1"); err == nil {
		t.Error("thời điểm hỏng phải là lỗi")
	}
}
