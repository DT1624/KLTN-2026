package chain

// Kiem thu vi voi gas (tap.go) voi fullnode gia CO TRANG THAI (giao dich gia ap he qua vao so seq / so du).
// BCS doi chieu voi vector LAY TU NGUON DOC LAP: fullnode Aptos testnet /transactions/encode_submission
// (tests/fixtures/gas-tap-encode.json), khong phai gia tri tu suy ra tu ma.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/config"
)

type tapVector struct {
	Request struct {
		Sender  string `json:"sender"`
		Seq     string `json:"sequence_number"`
		MaxGas  string `json:"max_gas_amount"`
		Price   string `json:"gas_unit_price"`
		Expiry  string `json:"expiration_timestamp_secs"`
		Payload struct {
			Arguments []string `json:"arguments"`
		} `json:"payload"`
	} `json:"request"`
	ChainID int    `json:"chainId"`
	Message string `json:"signingMessageHex"`
}

func loadTapVectors(t *testing.T) []tapVector {
	t.Helper()
	b, err := os.ReadFile("../../../tests/fixtures/gas-tap-encode.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []tapVector `json:"vectors"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) < 2 {
		t.Fatalf("fixture thieu vector: %d", len(f.Vectors))
	}
	return f.Vectors
}

func mustU64(t *testing.T, s string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// BCS + thong diep ky phai KHOP TUNG BYTE voi encode_submission cua fullnode Aptos that.
func TestTapSigningMessageGoldenAptos(t *testing.T) {
	for i, v := range loadTapVectors(t) {
		raw, err := BuildTapRawTx(v.Request.Sender, v.Request.Payload.Arguments[0], mustU64(t, v.Request.Seq),
			mustU64(t, v.Request.Payload.Arguments[1]), mustU64(t, v.Request.MaxGas), mustU64(t, v.Request.Price),
			mustU64(t, v.Request.Expiry), uint8(v.ChainID))
		if err != nil {
			t.Fatal(err)
		}
		got := "0x" + hex.EncodeToString(TapSigningMessage(raw))
		if got != v.Message {
			t.Errorf("vector %d: thong diep ky lech\n got  %s\n want %s", i, got, v.Message)
		}
		// Phan sau tien to 32 byte la BCS RawTransaction thuan.
		if "0x"+hex.EncodeToString(raw) != "0x"+v.Message[2+64:] {
			t.Errorf("vector %d: BCS RawTransaction lech", i)
		}
	}
}

func TestTapRawTxChainIDAndFieldSensitivity(t *testing.T) {
	v := loadTapVectors(t)[0]
	base := func(chain uint8, seq uint64) string {
		raw, _ := BuildTapRawTx(v.Request.Sender, v.Request.Payload.Arguments[0], seq, 30000000, 2000, 100, 1800000000, chain)
		return hex.EncodeToString(raw)
	}
	if base(2, 7) == base(1, 7) || base(2, 7) == base(2, 8) {
		t.Fatal("chain id va seq phai nam trong BCS")
	}
	if _, err := BuildTapRawTx("zzz", v.Request.Sender, 1, 1, 1, 1, 1, 2); err == nil {
		t.Fatal("dia chi gui sai phai bi tu choi")
	}
}

func tapSeed(b byte) string { return strings.Repeat(fmt.Sprintf("%02x", b), 32) }

func TestNewTapKeyValidationNoLeak(t *testing.T) {
	c := New(&config.Config{})
	for _, bad := range []string{"", "zz", strings.Repeat("a", 62), strings.Repeat("a", 66), "0x" + strings.Repeat("a", 62)} {
		_, err := NewTap(c, bad)
		if err == nil {
			t.Fatalf("khoa %q phai bi tu choi", bad)
		}
		if bad != "" && strings.Contains(err.Error(), bad) {
			t.Fatalf("loi chua gia tri khoa: %v", err)
		}
	}
	tp, err := NewTap(c, "0x"+tapSeed(7))
	if err != nil {
		t.Fatal(err)
	}
	if !reTx.MatchString(tp.Address()) { // 0x + 64 hex
		t.Fatalf("dia chi vi voi khong dung dang: %s", tp.Address())
	}
}

// Chu ky cua Drip phai verify duoc bang khoa cong khai da gui, tren thong diep dung chuan.
// ---------- Fullnode gia co trang thai ----------

// gas that cua giao dich dau tien cua vi voi (kem tao tai khoan nguoi nhan) tren Aptos testnet.
const tapRealFirstGas = 10335

type tapNode struct {
	srv *httptest.Server
	t   *testing.T

	mu       sync.Mutex
	seq      uint64            // sequence_number tren "chuoi"
	posts    []uint64          // seq cua moi POST nhan duoc
	postHdrs []string          // Authorization cua moi request
	balances map[string]string // dia chi -> so du (chuoi); khong co => 404
	txs      map[string]string // hash -> than JSON by_hash
	// hanh vi
	postHook   func(n int, body map[string]any, w http.ResponseWriter) bool // true = da tra loi
	sigFail    bool
	byHashHook func(n int, hash string, w http.ResponseWriter) bool
	byHashN    int
	chainID    uint8
	gets       int // so GET /accounts/<vi voi>
	tapAddr    string
	committed  map[string]map[string]any // hash -> noi dung da ap
}

func newTapNode(t *testing.T) *tapNode {
	n := &tapNode{t: t, balances: map[string]string{}, txs: map[string]string{}, chainID: 2, committed: map[string]map[string]any{}}
	n.srv = httptest.NewServer(http.HandlerFunc(n.serve))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *tapNode) serve(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	n.postHdrs = append(n.postHdrs, r.Header.Get("Authorization"))
	n.mu.Unlock()
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/estimate_gas_price":
		_, _ = w.Write([]byte(`{"gas_estimate":100}`))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/accounts/") && strings.Contains(p, "/balance/"):
		addr := strings.Split(strings.TrimPrefix(p, "/accounts/"), "/")[0]
		n.mu.Lock()
		b, ok := n.balances[addr]
		n.mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"message":"Account not found","error_code":"account_not_found"}`))
			return
		}
		_, _ = w.Write([]byte(b))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/accounts/"):
		n.mu.Lock()
		n.gets++
		s := n.seq
		n.mu.Unlock()
		_, _ = fmt.Fprintf(w, `{"sequence_number":"%d","authentication_key":"0x00"}`, s)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/transactions/by_hash/"):
		h := strings.TrimPrefix(p, "/transactions/by_hash/")
		n.mu.Lock()
		n.byHashN++
		k := n.byHashN
		hook := n.byHashHook
		body, ok := n.txs[h]
		n.mu.Unlock()
		if hook != nil && hook(k, h, w) {
			return
		}
		if !ok {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"message":"not found","error_code":"transaction_not_found"}`))
			return
		}
		_, _ = w.Write([]byte(body))
	case r.Method == http.MethodPost && p == "/transactions":
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		n.mu.Lock()
		seq, _ := strconv.ParseUint(body["sequence_number"].(string), 10, 64)
		n.posts = append(n.posts, seq)
		k := len(n.posts)
		hook := n.postHook
		n.mu.Unlock()
		if hook != nil && hook(k, body, w) {
			return
		}
		n.accept(w, body, seq)
	default:
		http.NotFound(w, r)
	}
}

// accept ap giao dich: kiem chu ky THAT (dung BCS da dung), seq khop; tang seq; luu giao dich da chot.
func (n *tapNode) accept(w http.ResponseWriter, body map[string]any, seq uint64) {
	sig := body["signature"].(map[string]any)
	pub, _ := hex.DecodeString(strings.TrimPrefix(sig["public_key"].(string), "0x"))
	sg, _ := hex.DecodeString(strings.TrimPrefix(sig["signature"].(string), "0x"))
	args := body["payload"].(map[string]any)["arguments"].([]any)
	amt, _ := strconv.ParseUint(args[1].(string), 10, 64)
	mg, _ := strconv.ParseUint(body["max_gas_amount"].(string), 10, 64)
	gp, _ := strconv.ParseUint(body["gas_unit_price"].(string), 10, 64)
	ex, _ := strconv.ParseUint(body["expiration_timestamp_secs"].(string), 10, 64)
	raw, err := BuildTapRawTx(body["sender"].(string), args[0].(string), seq, amt, mg, gp, ex, n.chainID)
	if err != nil || !ed25519.Verify(pub, TapSigningMessage(raw), sg) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"message":"bad signature","error_code":"vm_error","vm_error_code":"INVALID_SIGNATURE"}`))
		return
	}
	// Aptos testnet that (mo phong 24/12/2026): max_gas 5000 bi tu choi truoc khi chay, vi moi can toi 10.335 don vi.
	if mg < tapRealFirstGas {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"message":"Invalid transaction: Type: Validation Code: MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS","error_code":"vm_error","vm_error_code":14}`))
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if seq < n.seq {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"message":"Invalid transaction: SEQUENCE_NUMBER_TOO_OLD","error_code":"vm_error","vm_error_code":"SEQUENCE_NUMBER_TOO_OLD"}`))
		return
	}
	if seq > n.seq {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"message":"Invalid transaction: SEQUENCE_NUMBER_TOO_NEW","error_code":"vm_error","vm_error_code":"SEQUENCE_NUMBER_TOO_NEW"}`))
		return
	}
	n.seq++
	hash := fmt.Sprintf("0x%064x", seq+1)
	committed := map[string]any{
		"type": "user_transaction", "hash": hash, "success": true, "vm_status": "Executed successfully",
		"sender": body["sender"],
		"payload": map[string]any{
			"function": "0x1::aptos_account::transfer", "arguments": args, "type_arguments": []any{},
		},
	}
	b, _ := json.Marshal(committed)
	n.txs[hash] = string(b)
	n.committed[hash] = committed
	w.WriteHeader(202)
	_, _ = fmt.Fprintf(w, `{"type":"pending_transaction","hash":"%s"}`, hash)
}

func (n *tapNode) postSeqs() []uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]uint64(nil), n.posts...)
}

func (n *tapNode) newTap(t *testing.T, apiKey string) (*Tap, *Client) {
	t.Helper()
	cfg := &config.Config{ChainFullnode: n.srv.URL, ChainID: 2, ChainAPIKey: config.ChainAPIKeySecret(apiKey)}
	c := New(cfg)
	tp, err := NewTap(c, tapSeed(9))
	if err != nil {
		t.Fatal(err)
	}
	n.tapAddr = tp.Address()
	return tp, c
}

var tapRecipient = "0x" + strings.Repeat("0", 62) + "b2"

func tctx(t *testing.T, d time.Duration) context.Context {
	c, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return c
}

func TestTapDripHappyPathReadsFreshSeq(t *testing.T) {
	n := newTapNode(t)
	n.seq = 41
	tp, _ := n.newTap(t, "")
	h, err := tp.Drip(tctx(t, 20*time.Second), tapRecipient, 30000000)
	if err != nil {
		t.Fatal(err)
	}
	if got := n.postSeqs(); len(got) != 1 || got[0] != 41 {
		t.Fatalf("POST seq = %v, mong [41]", got)
	}
	if h != fmt.Sprintf("0x%064x", 42) {
		t.Fatalf("hash = %s", h)
	}
	// seq doi ben ngoai (vd. nap tay tu vi khac) => lan sau phai doc lai, khong dung bo nho.
	n.mu.Lock()
	n.seq = 100
	n.mu.Unlock()
	if _, err := tp.Drip(tctx(t, 20*time.Second), tapRecipient, 30000000); err != nil {
		t.Fatal(err)
	}
	if got := n.postSeqs(); len(got) != 2 || got[1] != 100 {
		t.Fatalf("POST seq = %v, mong lan hai = 100 (doc moi lan)", got)
	}
}

func TestTapDripConcurrentUniqueSeq(t *testing.T) {
	n := newTapNode(t)
	tp, _ := n.newTap(t, "")
	const N = 20
	var wg sync.WaitGroup
	errs := make(chan error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := tp.Drip(tctx(t, 60*time.Second), tapRecipient, 30000000)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	seen := map[uint64]int{}
	for _, s := range n.postSeqs() {
		seen[s]++
	}
	if len(seen) != N {
		t.Fatalf("mong %d seq khac nhau, duoc %v", N, seen)
	}
	for s, c := range seen {
		if c != 1 || s >= N {
			t.Fatalf("seq %d gui %d lan (mong 1, seq < %d)", s, c, N)
		}
	}
}

func TestTapDripRetriesOnceOnSequenceTooOld(t *testing.T) {
	n := newTapNode(t)
	n.seq = 5
	tp, _ := n.newTap(t, "")
	// POST dau: gia lap seq tren chuoi da nhay len (vi khac gui) nen seq 5 bi TOO_OLD.
	n.postHook = func(k int, _ map[string]any, w http.ResponseWriter) bool {
		if k != 1 {
			return false
		}
		n.mu.Lock()
		n.seq = 9
		n.mu.Unlock()
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"message":"Invalid transaction: SEQUENCE_NUMBER_TOO_OLD","vm_error_code":"SEQUENCE_NUMBER_TOO_OLD"}`))
		return true
	}
	if _, err := tp.Drip(tctx(t, 20*time.Second), tapRecipient, 1); err != nil {
		t.Fatal(err)
	}
	if got := n.postSeqs(); len(got) != 2 || got[0] != 5 || got[1] != 9 {
		t.Fatalf("POST seq = %v, mong [5 9]", got)
	}
}

func TestTapDripSequenceErrorRetriesOnlyOnce(t *testing.T) {
	n := newTapNode(t)
	tp, _ := n.newTap(t, "")
	n.postHook = func(_ int, _ map[string]any, w http.ResponseWriter) bool {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"vm_error_code":"SEQUENCE_NUMBER_TOO_NEW"}`))
		return true
	}
	_, err := tp.Drip(tctx(t, 20*time.Second), tapRecipient, 1)
	if err == nil || !strings.Contains(err.Error(), "SEQUENCE_NUMBER_TOO_NEW") || errors.Is(err, ErrTapUnknown) {
		t.Fatalf("mong tu choi dut khoat (SEQUENCE_NUMBER_TOO_NEW) sau 1 lan thu lai, duoc %v", err)
	}
	if got := n.postSeqs(); len(got) != 2 {
		t.Fatalf("POST %v: mong dung 2 lan (1 + 1 thu lai)", got)
	}
}

func TestTapDripOtherRejectionNotRetried(t *testing.T) {
	n := newTapNode(t)
	tp, _ := n.newTap(t, "")
	n.postHook = func(_ int, _ map[string]any, w http.ResponseWriter) bool {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"vm_error_code":"INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE"}`))
		return true
	}
	_, err := tp.Drip(tctx(t, 20*time.Second), tapRecipient, 1)
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || errors.Is(err, ErrTapUnknown) {
		t.Fatalf("mong tu choi dut khoat HTTP 400, duoc %v", err)
	}
	if len(n.postSeqs()) != 1 {
		t.Fatalf("khong duoc gui lai: %v", n.postSeqs())
	}
}

// POST khong ro ket qua (5xx / het gio): KHONG gui lai cung seq; lan sau ErrTapCooling, khong cham chuoi.
func TestTapDripPostTimeoutCoolsDown(t *testing.T) {
	for name, hook := range map[string]func(int, map[string]any, http.ResponseWriter) bool{
		"5xx": func(_ int, _ map[string]any, w http.ResponseWriter) bool { w.WriteHeader(503); return true },
		"hang": func(_ int, _ map[string]any, w http.ResponseWriter) bool {
			time.Sleep(1500 * time.Millisecond)
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newTapNode(t)
			tp, _ := n.newTap(t, "")
			n.postHook = hook
			ctx := tctx(t, 20*time.Second)
			if name == "hang" {
				ctx = tctx(t, 600*time.Millisecond) // ngu canh het han trong luc POST
			}
			_, err := tp.Drip(ctx, tapRecipient, 1)
			if !errors.Is(err, ErrTapUnknown) {
				t.Fatalf("mong ErrTapUnknown, duoc %v", err)
			}
			n.mu.Lock()
			getsBefore, postsBefore := n.gets, len(n.posts)
			n.mu.Unlock()
			_, err = tp.Drip(tctx(t, 20*time.Second), tapRecipient, 1)
			if !errors.Is(err, ErrTapCooling) {
				t.Fatalf("mong ErrTapCooling, duoc %v", err)
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			if n.gets != getsBefore || len(n.posts) != postsBefore {
				t.Fatalf("khi nguoi khong duoc cham chuoi: gets %d->%d posts %d->%d", getsBefore, n.gets, postsBefore, len(n.posts))
			}
		})
	}
}

func TestTapDripPollsPendingThenCommitted(t *testing.T) {
	n := newTapNode(t)
	tp, _ := n.newTap(t, "")
	n.byHashHook = func(k int, h string, w http.ResponseWriter) bool {
		if k <= 2 { // 404 roi pending, roi moi chot
			if k == 1 {
				w.WriteHeader(404)
				_, _ = w.Write([]byte(`{"error_code":"transaction_not_found"}`))
			} else {
				_, _ = fmt.Fprintf(w, `{"type":"pending_transaction","hash":"%s"}`, h)
			}
			return true
		}
		return false
	}
	start := time.Now()
	if _, err := tp.Drip(tctx(t, 20*time.Second), tapRecipient, 1); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	k := n.byHashN
	n.mu.Unlock()
	if k != 3 || time.Since(start) < 1200*time.Millisecond {
		t.Fatalf("mong tham do 3 lan (404, pending, committed); duoc %d lan sau %v", k, time.Since(start))
	}
}

func TestTapDripCommittedFailureAndMismatch(t *testing.T) {
	cases := map[string]struct {
		mutate func(m map[string]any)
		want   string
	}{
		"success false": {func(m map[string]any) { m["success"] = false; m["vm_status"] = "Move abort" }, "thất bại trên chuỗi: Move abort"},
		"sai nguoi gui": {func(m map[string]any) { m["sender"] = "0x" + strings.Repeat("0", 63) + "5" }, "không do ví vòi gửi"},
		"sai ham":       {func(m map[string]any) { m["payload"].(map[string]any)["function"] = "0x1::coin::transfer" }, "không đúng hàm"},
		"sai nguoi nhan": {func(m map[string]any) {
			m["payload"].(map[string]any)["arguments"] = []any{"0x" + strings.Repeat("0", 63) + "9", "1"}
		}, "không đúng người nhận hoặc số lượng"},
		"sai so luong": {func(m map[string]any) { m["payload"].(map[string]any)["arguments"] = []any{tapRecipient, "2"} }, "không đúng người nhận hoặc số lượng"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			n := newTapNode(t)
			tp, _ := n.newTap(t, "")
			n.byHashHook = func(_ int, h string, w http.ResponseWriter) bool {
				n.mu.Lock()
				m := n.committed[h]
				n.mu.Unlock()
				cp := map[string]any{}
				for k, v := range m {
					cp[k] = v
				}
				pl := map[string]any{}
				for k, v := range m["payload"].(map[string]any) {
					pl[k] = v
				}
				cp["payload"] = pl
				if name == "sai nguoi gui" {
					cp["sender"] = m["sender"]
				}
				c.mutate(cp)
				b, _ := json.Marshal(cp)
				_, _ = w.Write(b)
				return true
			}
			_, err := tp.Drip(tctx(t, 20*time.Second), tapRecipient, 1)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("mong loi chua %q, duoc %v", c.want, err)
			}
			if errors.Is(err, ErrTapUnknown) {
				t.Fatal("giao dich da chot sai khong phai 'chua ro'")
			}
		})
	}
}

func TestTapDripNeverCommittedIsUnknownAndCools(t *testing.T) {
	n := newTapNode(t)
	tp, _ := n.newTap(t, "")
	n.byHashHook = func(_ int, h string, w http.ResponseWriter) bool {
		_, _ = fmt.Fprintf(w, `{"type":"pending_transaction","hash":"%s"}`, h)
		return true
	}
	_, err := tp.Drip(tctx(t, 2*time.Second), tapRecipient, 1)
	if !errors.Is(err, ErrTapUnknown) {
		t.Fatalf("mong ErrTapUnknown, duoc %v", err)
	}
	if _, err := tp.Drip(tctx(t, 5*time.Second), tapRecipient, 1); !errors.Is(err, ErrTapCooling) {
		t.Fatalf("mong ErrTapCooling, duoc %v", err)
	}
}

func TestTapDripRejectsBadRecipientBeforeAnyCall(t *testing.T) {
	n := newTapNode(t)
	tp, _ := n.newTap(t, "")
	if _, err := tp.Drip(tctx(t, 5*time.Second), "khong-phai-dia-chi", 1); err == nil {
		t.Fatal("dia chi sai phai bi tu choi")
	}
	if n.gets != 0 || len(n.postSeqs()) != 0 {
		t.Fatal("khong duoc cham chuoi")
	}
}

func TestClientBalance(t *testing.T) {
	n := newTapNode(t)
	_, c := n.newTap(t, "")
	addr := "0x" + strings.Repeat("0", 62) + "c3"
	n.balances[addr] = `"19999999"`
	if b, err := c.Balance(tctx(t, 5*time.Second), addr); err != nil || b != 19999999 {
		t.Fatalf("balance = %d, %v", b, err)
	}
	if b, err := c.Balance(tctx(t, 5*time.Second), "0x"+strings.Repeat("0", 62)+"c4"); err != nil || b != 0 {
		t.Fatalf("404 phai ra 0: %d, %v", b, err)
	}
	n.balances[addr] = `"abc"`
	if _, err := c.Balance(tctx(t, 5*time.Second), addr); err == nil {
		t.Fatal("phan hoi sai dinh dang phai la loi")
	}
}

// Khoa API: dung header Bearer o GET, view va POST; khong co khoa thi khong co header.
func TestChainAPIKeyHeader(t *testing.T) {
	for _, key := range []string{"", "k-test-123"} {
		n := newTapNode(t)
		tp, c := n.newTap(t, key)
		_, _ = c.Balance(tctx(t, 5*time.Second), tapRecipient)                       // GET
		_, _ = c.View(tctx(t, 5*time.Second), "0x1::x::y")                           // POST /view (fullnode gia 404 la du)
		if _, err := tp.Drip(tctx(t, 20*time.Second), tapRecipient, 1); err != nil { // GET + POST /transactions
			t.Fatal(err)
		}
		n.mu.Lock()
		hs := append([]string(nil), n.postHdrs...)
		n.mu.Unlock()
		if len(hs) < 6 {
			t.Fatalf("it request hon mong doi: %d", len(hs))
		}
		want := ""
		if key != "" {
			want = "Bearer " + key
		}
		for i, h := range hs {
			if h != want {
				t.Fatalf("key=%q request %d: Authorization = %q, mong %q", key, i, h, want)
			}
		}
	}
}
