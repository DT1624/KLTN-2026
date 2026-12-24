package chain

// Unit test cho client.go (argMatches, VerifyTransactionArgs, rpc retry, helper).
// Mau phan hoi fullnode lay tu tests/api/tx-binding.mjs (ham tx(), dong ~176-185):
// sender dang rut gon, u64 la chuoi thap phan, vector<u8> la chuoi hex, vector<u64> la
// mang chuoi, payload.function dang "<dia chi rut gon>::module::ham".

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

const (
	testContract = "0x0ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3"
	// Dang fullnode in: bo so 0 dau cua dia chi module (S-04).
	shortContract = "0xede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3"
	sender64      = "0x00000000000000000000000000000000000000000000000000000000000abc12"
	senderShort   = "0xabc12"
	testTxHash    = "0x" + "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
)

func newTestClient(url string, verify bool) *Client {
	return New(&config.Config{ContractAddress: testContract, ChainFullnode: url, VerifyOnChain: verify})
}

func TestArgMatchesTable(t *testing.T) {
	cases := []struct {
		name   string
		actual any
		want   Arg
		ok     bool
	}{
		{"address rut gon == day du", "0xabc12", ArgAddress(sender64), true},
		{"address day du == rut gon", sender64, ArgAddress("0xabc12"), true},
		{"address hoa == thuong", "0xABC12", ArgAddress("0xabc12"), true},
		{"address khac", "0xabc13", ArgAddress("0xabc12"), false},
		{"address thuc te hong", "0xzz", ArgAddress("0xabc12"), false},
		{"address ky vong hong", "0xabc12", ArgAddress("0xzz"), false},
		{"address la so", 12.0, ArgAddress("0xabc12"), false},
		{"u64 chuoi dung", "41", ArgU64(41), true},
		{"u64 chuoi sai", "42", ArgU64(41), false},
		{"u64 so JSON bi tu choi", 41.0, ArgU64(41), false},
		{"u64 so 0 dau khac chuoi", "041", ArgU64(41), false},
		{"bytes hoa == thuong", "0xABCDEF", ArgBytes("0xabcdef"), true},
		{"bytes thuong == hoa", "0xabcdef", ArgBytes("0xABCDEF"), true},
		{"bytes khac", "0xabcdee", ArgBytes("0xabcdef"), false},
		{"bytes rong", "0x", ArgBytes("0x"), true},
		{"bytes thieu 0x", "abcdef", ArgBytes("0xabcdef"), false},
		{"bytes mang so (dang cu) bi tu choi", []any{1.0, 2.0}, ArgBytes("0x0102"), false},
		{"u64s dung", []any{"3", "1", "2"}, ArgU64s([]int64{3, 1, 2}), true},
		{"u64s sai thu tu", []any{"1", "2", "3"}, ArgU64s([]int64{3, 1, 2}), false},
		{"u64s thieu phan tu", []any{"3", "1"}, ArgU64s([]int64{3, 1, 2}), false},
		{"u64s thua phan tu", []any{"3", "1", "2", "9"}, ArgU64s([]int64{3, 1, 2}), false},
		{"u64s phan tu la so", []any{3.0, 1.0, 2.0}, ArgU64s([]int64{3, 1, 2}), false},
		{"u64s mot phan tu la so", []any{"3", 1.0, "2"}, ArgU64s([]int64{3, 1, 2}), false},
		{"u64s thuc te la chuoi", "3,1,2", ArgU64s([]int64{3, 1, 2}), false},
		{"u64s rong == rong", []any{}, ArgU64s(nil), true},
		{"u64s rong vs mot phan tu", []any{}, ArgU64s([]int64{0}), false},
		{"actual nil / address", nil, ArgAddress("0xabc12"), false},
		{"actual nil / u64", nil, ArgU64(0), false},
		{"actual nil / bytes rong", nil, ArgBytes("0x"), false},
		{"actual nil / u64s rong", nil, ArgU64s(nil), false},
	}
	for _, c := range cases {
		if got := argMatches(c.actual, c.want); got != c.ok {
			t.Errorf("%s: argMatches(%#v, %#v) = %v, mong %v", c.name, c.actual, c.want, got, c.ok)
		}
	}
}

// fakeNode: fullnode gia dem so lan goi, tra dung mot giao dich.
type fakeNode struct {
	srv   *httptest.Server
	calls atomic.Int32
}

func newFakeNode(t *testing.T, status int, body any) *fakeNode {
	t.Helper()
	f := &fakeNode{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func goodTx() map[string]any {
	return map[string]any{
		"hash": testTxHash, "success": true, "vm_status": "Executed successfully",
		"sender": senderShort,
		"payload": map[string]any{
			"type":      "entry_function_payload",
			"function":  shortContract + "::vc_anchor::anchor_batch",
			"arguments": []any{"0xdeadbeef", "1", []any{"7", "8"}},
		},
	}
}

func wantHTTPErr(t *testing.T, err error, status int, contains string) {
	t.Helper()
	var he *httpx.Error
	if !errors.As(err, &he) {
		t.Fatalf("mong *httpx.Error (%d, %q), nhan %v", status, contains, err)
	}
	if he.Status != status || !strings.Contains(he.Message, contains) {
		t.Fatalf("mong %d chua %q, nhan %d %q", status, contains, he.Status, he.Message)
	}
}

func TestVerifyTransactionArgsOrderAndReasons(t *testing.T) {
	fn := testContract + "::vc_anchor::anchor_batch"
	args := []Arg{ArgBytes("0xDEADBEEF"), ArgU64(1), ArgU64s([]int64{7, 8})}
	ctx := context.Background()

	t.Run("hash sai dinh dang: khong goi fullnode", func(t *testing.T) {
		n := newFakeNode(t, 200, goodTx())
		c := newTestClient(n.srv.URL, true)
		_, err := c.VerifyTransactionArgs(ctx, "0x123", fn, sender64, args)
		wantHTTPErr(t, err, 400, "txHash không đúng định dạng")
		if n.calls.Load() != 0 {
			t.Fatalf("kiem re phai di truoc: da goi fullnode %d lan", n.calls.Load())
		}
	})
	t.Run("404 => khong tim thay", func(t *testing.T) {
		n := newFakeNode(t, 404, map[string]any{"message": "not found"})
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		wantHTTPErr(t, err, 400, "Không tìm thấy giao dịch này trên chuỗi")
	})
	t.Run("success=false", func(t *testing.T) {
		tx := goodTx()
		tx["success"] = false
		tx["vm_status"] = "Move abort 0x5"
		n := newFakeNode(t, 200, tx)
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		wantHTTPErr(t, err, 400, "Giao dịch thất bại trên chuỗi: Move abort 0x5")
	})
	t.Run("sai ham", func(t *testing.T) {
		tx := goodTx()
		tx["payload"].(map[string]any)["function"] = shortContract + "::vc_anchor::reissue"
		n := newFakeNode(t, 200, tx)
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		wantHTTPErr(t, err, 400, "Giao dịch gọi hàm")
	})
	t.Run("thieu ham (payload rong)", func(t *testing.T) {
		tx := goodTx()
		tx["payload"] = map[string]any{}
		n := newFakeNode(t, 200, tx)
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		wantHTTPErr(t, err, 400, "Giao dịch gọi hàm")
	})
	t.Run("sai sender dang rut gon", func(t *testing.T) {
		tx := goodTx()
		tx["sender"] = "0xabc13"
		n := newFakeNode(t, 200, tx)
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		wantHTTPErr(t, err, 400, "Người gửi giao dịch không khớp")
	})
	t.Run("sai args: bao dung vi tri", func(t *testing.T) {
		for pos, mut := range map[int]any{0: "0xdeadbeee", 1: "2", 2: []any{"8", "7"}} {
			tx := goodTx()
			a := tx["payload"].(map[string]any)["arguments"].([]any)
			a[pos] = mut
			n := newFakeNode(t, 200, tx)
			_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
			wantHTTPErr(t, err, 400, fmt.Sprintf("Tham số thứ %d", pos+1))
		}
	})
	t.Run("thieu tham so => khop actual nil => tu choi", func(t *testing.T) {
		tx := goodTx()
		tx["payload"].(map[string]any)["arguments"] = []any{"0xdeadbeef"}
		n := newFakeNode(t, 200, tx)
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		wantHTTPErr(t, err, 400, "Tham số thứ 2")
	})
	t.Run("Arg rong bi bo qua", func(t *testing.T) {
		n := newFakeNode(t, 200, goodTx())
		tx, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, []Arg{{}, {}, ArgU64s([]int64{7, 8})})
		if err != nil || tx == nil {
			t.Fatalf("mong ok, nhan %v", err)
		}
	})
	t.Run("thu tu: ham sai va sender sai => bao ham truoc", func(t *testing.T) {
		tx := goodTx()
		tx["payload"].(map[string]any)["function"] = shortContract + "::vc_anchor::reissue"
		tx["sender"] = "0xabc13"
		n := newFakeNode(t, 200, tx)
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		wantHTTPErr(t, err, 400, "Giao dịch gọi hàm")
	})
	t.Run("thu tu: sender sai va args sai => bao sender truoc", func(t *testing.T) {
		tx := goodTx()
		tx["sender"] = "0xabc13"
		tx["payload"].(map[string]any)["arguments"] = []any{"0x00", "9", []any{}}
		n := newFakeNode(t, 200, tx)
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		wantHTTPErr(t, err, 400, "Người gửi giao dịch không khớp")
	})
	t.Run("dung het (ham rut gon vs day du, sender rut gon vs day du, bytes hoa/thuong)", func(t *testing.T) {
		n := newFakeNode(t, 200, goodTx())
		tx, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, args)
		if err != nil {
			t.Fatalf("mong ok, nhan %v", err)
		}
		if tx == nil || tx.Hash != testTxHash {
			t.Fatalf("giao dich tra ve sai: %+v", tx)
		}
		if n.calls.Load() != 1 {
			t.Fatalf("mong 1 lan goi fullnode, co %d", n.calls.Load())
		}
	})
	t.Run("VerifyTransactionArgs(args=nil) cung kiem sender", func(t *testing.T) {
		tx := goodTx()
		tx["sender"] = "0xabc13"
		n := newFakeNode(t, 200, tx)
		// VerifyTransaction (khong args) da go o 145.81: VerifyTransactionArgs voi args=nil giu cung phep kiem sender.
		_, err := newTestClient(n.srv.URL, true).VerifyTransactionArgs(ctx, testTxHash, fn, sender64, nil)
		wantHTTPErr(t, err, 400, "Người gửi giao dịch không khớp")
	})
}

func TestVerifyTransactionArgs_OfflineModeSkips(t *testing.T) {
	n := newFakeNode(t, 500, map[string]any{})
	c := newTestClient(n.srv.URL, false)
	// Hash va sender hong van bi bo qua: che do offline khong doc chuoi, khong kiem gi.
	tx, err := c.VerifyTransactionArgs(context.Background(), "khong-phai-hash", "x::y::z", "khong-phai-dia-chi", []Arg{ArgU64(1)})
	if tx != nil || err != nil {
		t.Fatalf("mong (nil, nil), nhan (%v, %v)", tx, err)
	}
	if n.calls.Load() != 0 {
		t.Fatalf("che do offline khong duoc goi fullnode, da goi %d lan", n.calls.Load())
	}
}

func TestRPCRetryPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("co cho that (Retry-After, backoff) - bo qua o -short")
	}
	type step struct {
		status int
		retry  string
	}
	run := func(t *testing.T, method, path string, steps []step) (calls int, err error) {
		t.Helper()
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			i := int(n.Add(1)) - 1
			s := steps[min(i, len(steps)-1)]
			if s.retry != "" {
				w.Header().Set("Retry-After", s.retry)
			}
			w.WriteHeader(s.status)
			_, _ = w.Write([]byte(`[]`))
		}))
		defer srv.Close()
		c := newTestClient(srv.URL, true)
		var body any
		if method == http.MethodPost {
			body = map[string]any{"function": "f"}
		}
		_, err = c.rpc(context.Background(), method, path, body)
		return int(n.Load()), err
	}

	t.Run("GET 429 + Retry-After:1 roi 200 => 2 lan, thanh cong", func(t *testing.T) {
		calls, err := run(t, "GET", "/transactions/by_hash/x", []step{{429, "1"}, {200, ""}})
		if err != nil || calls != 2 {
			t.Fatalf("calls=%d err=%v, mong 2/nil", calls, err)
		}
	})
	t.Run("POST /view 503 roi 200 => 2 lan", func(t *testing.T) {
		calls, err := run(t, "POST", "/view", []step{{503, ""}, {200, ""}})
		if err != nil || calls != 2 {
			t.Fatalf("calls=%d err=%v, mong 2/nil", calls, err)
		}
	})
	t.Run("POST ghi 429 => 1 lan, khong thu lai", func(t *testing.T) {
		calls, err := run(t, "POST", "/transactions/simulate", []step{{429, "1"}, {200, ""}})
		wantHTTPErr(t, err, 502, "Fullnode trả 429")
		if calls != 1 {
			t.Fatalf("ghi khong duoc thu lai: %d lan goi", calls)
		}
	})
	t.Run("POST /transactions 503 => 1 lan", func(t *testing.T) {
		calls, err := run(t, "POST", "/transactions", []step{{503, ""}, {200, ""}})
		wantHTTPErr(t, err, 502, "Fullnode trả 503")
		if calls != 1 {
			t.Fatalf("ghi khong duoc thu lai: %d lan goi", calls)
		}
	})
	t.Run("GET 400 => 1 lan", func(t *testing.T) {
		calls, err := run(t, "GET", "/x", []step{{400, ""}, {200, ""}})
		wantHTTPErr(t, err, 502, "Fullnode trả 400")
		if calls != 1 {
			t.Fatalf("400 khong duoc thu lai: %d lan goi", calls)
		}
	})
	t.Run("GET 404 => 1 lan", func(t *testing.T) {
		calls, _ := run(t, "GET", "/x", []step{{404, ""}, {200, ""}})
		if calls != 1 {
			t.Fatalf("404 khong duoc thu lai: %d lan goi", calls)
		}
	})
	t.Run("503 lien tiep => dung maxAttempts", func(t *testing.T) {
		calls, err := run(t, "GET", "/x", []step{{503, ""}})
		wantHTTPErr(t, err, 502, "Fullnode trả 503")
		if calls != maxAttempts {
			t.Fatalf("calls=%d, mong %d", calls, maxAttempts)
		}
	})
	t.Run("429 lien tiep + Retry-After lon bi chan, van dung maxAttempts", func(t *testing.T) {
		calls, err := run(t, "POST", "/view", []step{{429, "1"}})
		wantHTTPErr(t, err, 502, "Fullnode trả 429")
		if calls != maxAttempts {
			t.Fatalf("calls=%d, mong %d", calls, maxAttempts)
		}
	})
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type plainNetErr struct{}

func (plainNetErr) Error() string   { return "net" }
func (plainNetErr) Timeout() bool   { return false }
func (plainNetErr) Temporary() bool { return false }

func TestIsTransientNetErr(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"canceled", context.Canceled, false},
		{"deadline", context.DeadlineExceeded, false},
		{"canceled boc trong", fmt.Errorf("wrap: %w", context.Canceled), false},
		{"ECONNRESET", syscall.ECONNRESET, true},
		{"ECONNRESET boc trong", fmt.Errorf("wrap: %w", syscall.ECONNRESET), true},
		{"ECONNREFUSED", syscall.ECONNREFUSED, false},
		{"DNS tam thoi", &net.DNSError{Err: "x", IsTemporary: true}, true},
		{"DNS timeout", &net.DNSError{Err: "x", IsTimeout: true}, true},
		{"DNS vinh vien (not found)", &net.DNSError{Err: "no such host", IsNotFound: true}, false},
		{"net.Error timeout", timeoutErr{}, true},
		{"net.Error khong timeout", plainNetErr{}, false},
		{"loi thuong", errors.New("boom"), false},
	}
	for _, c := range cases {
		if got := isTransientNetErr(c.err); got != c.want {
			t.Errorf("%s: isTransientNetErr = %v, mong %v", c.name, got, c.want)
		}
	}
}

func TestNormalizeMoveIDTable(t *testing.T) {
	long := "0x" + strings.Repeat("0", 63) + "1"
	cases := []struct{ in, want string }{
		{"0x1::m::f", long + "::m::f"},
		{"0X1::m::f", long + "::m::f"},
		{"0xABC::m::f", "0x" + strings.Repeat("0", 61) + "abc::m::f"},
		{"0x1::m", long + "::m"},
		{"khong-co-dau-hai-cham", "khong-co-dau-hai-cham"},
		{"zzz::m::f", "zzz::m::f"},
		{"::m::f", "::m::f"},
	}
	for _, c := range cases {
		if got := NormalizeMoveID(c.in); got != c.want {
			t.Errorf("NormalizeMoveID(%q) = %q, mong %q", c.in, got, c.want)
		}
	}
}

func TestFindEvent(t *testing.T) {
	mk := func(typ string, d map[string]any) struct {
		Type string         `json:"type"`
		Data map[string]any `json:"data"`
	} {
		return struct {
			Type string         `json:"type"`
			Data map[string]any `json:"data"`
		}{typ, d}
	}
	tx := &Transaction{}
	tx.Events = append(tx.Events,
		mk("0x1::other::OtherEvent", map[string]any{"k": "other"}),
		mk(shortContract+"::vc_anchor::VCBatchAnchoredEvent", map[string]any{"k": "first"}),
		mk(shortContract+"::vc_anchor::VCBatchAnchoredEvent", map[string]any{"k": "second"}),
	)
	if got := FindEvent(tx, testContract+"::vc_anchor::VCBatchAnchoredEvent"); got == nil || got["k"] != "first" {
		t.Errorf("mong su kien dau tien khop sau chuan hoa dia chi, nhan %v", got)
	}
	if got := FindEvent(tx, testContract+"::vc_anchor::RootRevokedEvent"); got != nil {
		t.Errorf("khong co su kien, nhan %v", got)
	}
	if got := FindEvent(nil, "x::y::z"); got != nil {
		t.Errorf("tx nil phai tra nil, nhan %v", got)
	}
	if got := FindEvent(&Transaction{}, "x::y::z"); got != nil {
		t.Errorf("khong su kien phai tra nil, nhan %v", got)
	}
}
