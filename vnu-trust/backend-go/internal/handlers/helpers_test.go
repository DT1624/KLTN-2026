package handlers

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Gói test KHÔNG có CSDL: API.Store = nil. Chỉ test hàm thuần hoặc hàm chỉ chạm a.Chain.
// Nhánh nào chạm a.Store sẽ panic (nil pointer) nên bị tránh: resolveRole nhánh GHI vai trò
// (UpdateEntityRole), mọi handler HTTP đầy đủ, batchChange/ChangeVCStatus (đọc/ghi CSDL).

const testContract = "0x00000000000000000000000000000000000000000000000000000000000000aa"

// viewFn trả (mã HTTP, thân JSON) cho một hàm view; fn là phần sau "::" cuối, vd "get_root".
type viewFn func(args []any) (int, any)

// fakeFullnode là fullnode giả cho POST /view; hàm không có trong map ⇒ 404 (mã chuỗi lỗi
// thật của fullnode với hàm không tồn tại). calls đếm số lần gọi theo tên hàm.
type fakeFullnode struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls map[string]int
}

func newFakeFullnode(t *testing.T, views map[string]viewFn) *fakeFullnode {
	t.Helper()
	f := &fakeFullnode{calls: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/view" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Function  string `json:"function"`
			Arguments []any  `json:"arguments"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		name := req.Function[strings.LastIndex(req.Function, "::")+2:]
		f.mu.Lock()
		f.calls[name]++
		f.mu.Unlock()
		h, ok := views[name]
		if !ok {
			http.Error(w, `{"message":"function not found"}`, http.StatusNotFound)
			return
		}
		code, body := h(req.Arguments)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeFullnode) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

// newChainAPI dựng API{Cfg, Chain} với Store = nil, Chain trỏ fullnode giả (VerifyOnChain bật,
// không offline).
func newChainAPI(t *testing.T, views map[string]viewFn) (*API, *fakeFullnode) {
	t.Helper()
	f := newFakeFullnode(t, views)
	cfg := &config.Config{ContractAddress: testContract, ChainFullnode: f.srv.URL, VerifyOnChain: true, ChainID: 250}
	return &API{Cfg: cfg, Chain: chain.New(cfg)}, f
}

func fixed(code int, body any) viewFn { return func([]any) (int, any) { return code, body } }

// bitsHex dựng bitstring BSL đúng StatusListBytes byte với các chỉ số cho trước bật; dạng
// "0x"+hex như fullnode trả cho vector<u8>.
func bitsHex(set ...int) string {
	b := make([]byte, chain.StatusListBytes)
	for _, i := range set {
		b[i>>3] |= 0x80 >> (uint(i) & 7)
	}
	return "0x" + hex.EncodeToString(b)
}

// statusListView trả get_status_list theo purpose (đối số thứ 2, số 0/1).
func statusListView(rev, sus string) viewFn {
	return func(args []any) (int, any) {
		p, _ := args[1].(float64)
		if p == 0 {
			return 200, []any{rev}
		}
		return 200, []any{sus}
	}
}

// rootView trả get_root: [tồn tại, issuer, vcType, count, anchoredAt, revoked, revokedAt]
// (thứ tự theo parseRoot / vc_anchor.move; u64 là chuỗi, u8 là số).
func rootView(exists bool, issuer string, vcType int, count string, revoked bool) viewFn {
	return fixed(200, []any{exists, issuer, vcType, count, "1700000000", revoked, "0"})
}

func ctx() context.Context { return context.Background() }

// mustErr kiểm lỗi là *httpx.Error đúng mã HTTP VÀ thông điệp chứa wantSub (bài học #2: không
// chỉ so mã trạng thái).
func mustErr(t *testing.T, err error, wantCode int, wantSub string) {
	t.Helper()
	if err == nil {
		t.Fatalf("mong lỗi %d chứa %q, nhận nil", wantCode, wantSub)
	}
	he, ok := err.(*httpx.Error)
	if !ok {
		t.Fatalf("lỗi không phải *httpx.Error: %T %v", err, err)
	}
	if he.Status != wantCode {
		t.Fatalf("mã = %d (%q), mong %d (%q)", he.Status, he.Message, wantCode, wantSub)
	}
	if !strings.Contains(he.Message, wantSub) {
		t.Fatalf("thông điệp = %q, mong chứa %q", he.Message, wantSub)
	}
}
