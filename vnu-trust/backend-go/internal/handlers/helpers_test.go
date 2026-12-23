package handlers

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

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
	txs   map[string]string // hash -> than JSON cua GET /transactions/by_hash/<hash>
}

// setTx dat giao dich (JSON that) cho GET /transactions/by_hash/<hash>; hash khong co => 404 nhu fullnode that.
func (f *fakeFullnode) setTx(hash, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.txs[hash] = body
}

func newFakeFullnode(t *testing.T, views map[string]viewFn) *fakeFullnode {
	t.Helper()
	f := &fakeFullnode{calls: map[string]int{}, txs: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/transactions/by_hash/") {
			h := strings.TrimPrefix(r.URL.Path, "/transactions/by_hash/")
			f.mu.Lock()
			body, ok := f.txs[h]
			f.calls["tx"]++
			f.mu.Unlock()
			if !ok {
				w.WriteHeader(404)
				_, _ = w.Write([]byte(`{"message":"Transaction not found","error_code":"transaction_not_found"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
			return
		}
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

// ctx: ngu canh cua moi ca; co HAN CHOT 60 s. Khong han chot thi mot vong lap vo han (vd doc danh sach theo trang khi fullnode gia luon tra
// cung mot trang day, dot bien G-roster-per-address pageSize=1) treo ca goi cho toi timeout 600 s cua `go test`; co han chot thi ca do DO sau <= 60 s.
func ctx() context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	time.AfterFunc(61*time.Second, cancel)
	return c
}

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

// fxV3 doc phan "response" cua mot fixture JSON THAT o tests/fixtures/v3-chain (tests/fixtures/multisig neu
// rel bat dau bang "multisig/"), tra ve dung nhu fullnode: mot viewFn 200. Gia tri ky vong trong test chep tu
// chinh tep fixture (doc bang mat), khong suy tu ma san pham.
func fxV3(t *testing.T, rel string) viewFn {
	t.Helper()
	b, err := os.ReadFile("../../../tests/fixtures/" + rel)
	if err != nil {
		t.Fatalf("khong doc duoc fixture %s: %v", rel, err)
	}
	var f struct {
		Response any `json:"response"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.Response == nil {
		t.Fatalf("fixture %s hong: %v", rel, err)
	}
	return fixed(200, f.Response)
}

// Dia chi / goc trong fixture v3-chain (world.json).
const (
	fxAdminAddr   = "0xcae69bb4265075ea0c6f33ebaa51ccfc121d5048a117dc3f6f3a2559221395f6"
	fxAdmin2Sus   = "0x4231e3f5c507f6c8b4a927b12d8bec8ba2fe46dd570986c130406597fecd8d79"
	fxIssuer1Addr = "0xefc9c394d9c94ffe99c83be72f1a477ded06797a41c0c0d3fdcb7ebaa18d53c3"
	fxHolderAddr  = "0x18ddb510f7199de2230b507c64a8fdd11822ba090332e7b0a294e9489f71f4ba"
	fxRootAddr    = "0x4a9f91b05d253b59755f6a38a75f35f1e8d0d624b25746a9747fffcc55812265"
	fxRootB1      = "0x83e241b309f4da531a5da40e493f0f51a2afd837f0df0f15572d72f0876b95b9"
	fxRootB2      = "0x0fd84c8b9d4387ef9ea511b8e245ef804f3f550a8bbbcaad73f9e525f1f79b5b"
	fxRootB5      = "0x41508b4d7f4588a7a7d293ce9f9095ce75445ef6f9a1667d17ef0fb52d6e757c"
	fxRootNone    = "0xff8a492fd9118dfcc7a27bd7d6cdc951c6604e2597ff7f6d967558d420713de0"
	fxMsAcct      = "0x6049f76df9ef88704c260ccc282a1e09ce1f0972a3993df2d016d5489e7e3387"
	fxMsOwner1    = "0xc3096fd0dfcf10f3479cbd4f77da92ff4a178667ae7737fb94841d196e6fe3dd"
	fxMsOwner2    = "0xd618c3ea5100b20f77e62c7aa2aa004d056765304750ba33ffdd0c1a23b1a43f"
)

// identityView tra get_identity theo dia chi: map dia chi (64 hex) -> viewFn than; khong co -> nguoi la (hasDID=false).
func identityView(t *testing.T, byAddr map[string]string) viewFn {
	return func(args []any) (int, any) {
		a, _ := args[0].(string)
		rel, ok := byAddr[a]
		if !ok {
			rel = "v3-chain/view-get_identity-dia-chi-la.json"
		}
		return fxV3(t, rel)(args)
	}
}

// atomicString la mot chuoi dung chung giua test va fullnode gia (doc/ghi an toan).
type atomicString struct {
	mu sync.Mutex
	v  string
}

func (a *atomicString) Store(s string) { a.mu.Lock(); a.v = s; a.mu.Unlock() }
func (a *atomicString) Load() string   { a.mu.Lock(); defer a.mu.Unlock(); return a.v }
