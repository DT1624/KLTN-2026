package handlers

// Voi phi giao dich: POST /api/gas/drip, GET /api/admin/gas-tap, /api/health (gasTap), di qua ROUTER that voi
// Postgres tam va fullnode gia CO TRANG THAI (so du, seq, giao dich da chot). Dac ta: docs/API.md muc
// "Voi phi giao dich (Aptos testnet)": thu tu kiem, ma, thong diep nguyen van.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/services"
)

const (
	gasRoot   = "0x00000000000000000000000000000000000000000000000000000000000000f0"
	gasStaff  = "0x00000000000000000000000000000000000000000000000000000000000000f1"
	gasSecret = "gas-test-jwt-secret-0123456789abcdef-xyz"
	gasMsgOff = "Dịch vụ chưa bật cấp phí giao dịch; hãy xin token ở trang faucet của Aptos testnet rồi thử lại"
	gasMsgEmp = "Vòi cấp phí giao dịch tạm hết; hãy xin token ở trang faucet của Aptos testnet rồi thử lại"
	gasMsgNo  = "Ví đã đủ phí giao dịch"
	gasMsgBad = "Không cấp được phí giao dịch, thử lại sau"
)

func gasAddr(n int) string { return fmt.Sprintf("0x%064x", 0x1000+n) }

// gasNode: fullnode giả có trạng thái cho vòi.
type gasNode struct {
	srv *httptest.Server

	mu       sync.Mutex
	balances map[string]uint64 // địa chỉ chuẩn hoá -> số dư; thiếu => 404
	seq      uint64
	posts    []map[string]any
	txs      map[string]string
	hook     func(n int, w http.ResponseWriter) bool // chạy ở POST /transactions; true = đã trả lời
	tapAddr  string
}

func newGasNode(t *testing.T) *gasNode {
	n := &gasNode{balances: map[string]uint64{}, txs: map[string]string{}}
	n.srv = httptest.NewServer(http.HandlerFunc(n.serve))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *gasNode) setBal(addr string, v uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.balances[addr] = v
}

func (n *gasNode) postCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.posts)
}

func (n *gasNode) serve(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/view":
		var req struct {
			Function  string `json:"function"`
			Arguments []any  `json:"arguments"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch {
		case strings.HasSuffix(req.Function, "::get_identity"):
			a, _ := req.Arguments[0].(string)
			_ = json.NewEncoder(w).Encode([]any{map[string]any{
				"has_did": false, "did_status": 0, "did_active": false, "did_string": "0x", "is_root": false,
				"admin_status": 1, "admin_active": a == gasStaff, "issuer_status": 0, "issuer_active": false,
				"vc_type_mask": "0", "expires_at": "0", "parent": "0x0", "can_delegate": false, "key_state": 0,
				"public_key": "0x", "auth_key": "0x",
			}})
		case strings.HasSuffix(req.Function, "::get_root_admin"):
			_ = json.NewEncoder(w).Encode([]any{gasRoot})
		case strings.HasSuffix(req.Function, "::owners"):
			// Chuỗi lỗi THẬT của fullnode khi tài khoản không phải multisig (tests/fixtures/multisig/40-...).
			w.WriteHeader(400)
			a := strings.TrimPrefix(req.Arguments[0].(string), "0x")
			_, _ = fmt.Fprintf(w, `{"message":"Failed to execute function: VMError { major_status: MISSING_DATA, sub_status: None, message: Some(\"Failed to borrow global resource from %s\"), exec_state: Some(ExecutionState { stack_trace: [] }), location: Module(ModuleId { address: 0000000000000000000000000000000000000000000000000000000000000001, name: Identifier(\"multisig_account\") }), indices: [], offsets: [(FunctionDefinitionIndex(19), 1)] }","error_code":"invalid_input","vm_error_code":null}`, a)
		default:
			http.Error(w, `{"message":"function not found"}`, 404)
		}
	case r.Method == http.MethodGet && p == "/estimate_gas_price":
		_, _ = w.Write([]byte(`{"gas_estimate":100}`))
	case r.Method == http.MethodGet && strings.Contains(p, "/balance/"):
		a := strings.Split(strings.TrimPrefix(p, "/accounts/"), "/")[0]
		n.mu.Lock()
		b, ok := n.balances[a]
		n.mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"message":"not found","error_code":"account_not_found"}`))
			return
		}
		_, _ = fmt.Fprintf(w, `"%d"`, b)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/accounts/"):
		n.mu.Lock()
		s := n.seq
		n.mu.Unlock()
		_, _ = fmt.Fprintf(w, `{"sequence_number":"%d"}`, s)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/transactions/by_hash/"):
		h := strings.TrimPrefix(p, "/transactions/by_hash/")
		n.mu.Lock()
		b, ok := n.txs[h]
		n.mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(b))
	case r.Method == http.MethodPost && p == "/transactions":
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		n.mu.Lock()
		n.posts = append(n.posts, body)
		k := len(n.posts)
		hook := n.hook
		n.mu.Unlock()
		if hook != nil && hook(k, w) {
			return
		}
		n.mu.Lock()
		n.seq++
		hash := fmt.Sprintf("0x%064x", 0xabc000+k)
		args := body["payload"].(map[string]any)["arguments"]
		tx, _ := json.Marshal(map[string]any{"type": "user_transaction", "hash": hash, "success": true,
			"vm_status": "Executed successfully", "sender": body["sender"],
			"payload": map[string]any{"function": "0x1::aptos_account::transfer", "arguments": args}})
		n.txs[hash] = string(tx)
		n.mu.Unlock()
		w.WriteHeader(202)
		_, _ = fmt.Fprintf(w, `{"type":"pending_transaction","hash":"%s"}`, hash)
	default:
		http.NotFound(w, r)
	}
}

type gasEnvT struct {
	t    *testing.T
	a    *API
	h    http.Handler
	st   *services.Store
	node *gasNode
	xff  int
}

func gasCfg(url string) *config.Config {
	return &config.Config{ContractAddress: testContract, ChainFullnode: url, VerifyOnChain: true, ChainID: 4,
		JWTSecret: gasSecret, JWTExpiry: time.Hour, AuthRateLimit: 100000, RateLimitPerMin: 100000, DIDMethod: "did:vnu",
		GasTapAmountOctas: 30_000_000, GasTapMinBalanceOctas: 20_000_000, GasTapFloorOctas: 500_000_000,
		GasTapPerAddrDay: 3, GasTapPerIPDay: 10, GasTapDailyMax: 150}
}

// newGasEnv: tapOn = false => vòi tắt (a.Tap = nil).
func newGasEnv(t *testing.T, tapOn bool, mod func(*config.Config)) *gasEnvT {
	t.Helper()
	st := testStore(t)
	node := newGasNode(t)
	cfg := gasCfg(node.srv.URL)
	if mod != nil {
		mod(cfg)
	}
	a := &API{Cfg: cfg, Store: st, Chain: chain.New(cfg)}
	if tapOn {
		tp, err := chain.NewTap(a.Chain, strings.Repeat("0a", 32))
		if err != nil {
			t.Fatal(err)
		}
		a.Tap = tp
		node.tapAddr = tp.Address()
		node.setBal(tp.Address(), 2_000_000_000)
	}
	return &gasEnvT{t: t, a: a, h: a.Routes(), st: st, node: node}
}

func (e *gasEnvT) token(addr string) string {
	tok, err := auth.Sign(gasSecret, time.Hour, addr, "did:vnu:"+addr, "holder", "0x"+strings.Repeat("11", 32))
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

type gasResp struct {
	code int
	msg  string
	data json.RawMessage
	hdr  http.Header
}

func (e *gasEnvT) do(method, path, as, body string, hdr map[string]string) gasResp {
	e.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if as != "" {
		r.Header.Set("Authorization", "Bearer "+e.token(as))
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if e.a.Cfg.TrustProxyHops > 0 { // mỗi yêu cầu một IP riêng để không chạm hạn mức tức thời 3/IP
		e.xff++
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("10.9.%d.%d", e.xff/250, e.xff%250+1))
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var env struct {
		Data  json.RawMessage `json:"data"`
		Error *string         `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		e.t.Fatalf("than khong phai JSON (%d): %s", w.Code, w.Body.String())
	}
	m := ""
	if env.Error != nil {
		m = *env.Error
	}
	return gasResp{w.Code, m, env.Data, w.Result().Header}
}

func (e *gasEnvT) drip(as, body string) gasResp {
	return e.do("POST", "/api/gas/drip", as, body, nil)
}

func (e *gasEnvT) rows(addr string) (statuses []string) {
	rs, err := e.st.DB.Pool.Query(context.Background(), `SELECT status FROM gas_drips WHERE address = $1 ORDER BY id`, addr)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rs.Close()
	for rs.Next() {
		var s string
		_ = rs.Scan(&s)
		statuses = append(statuses, s)
	}
	return
}

func (e *gasEnvT) seedSent(addr, ipHash string, n int) {
	e.t.Helper()
	for i := 0; i < n; i++ {
		_, err := e.st.DB.Pool.Exec(context.Background(),
			`INSERT INTO gas_drips (address, ip_hash, amount_octas, status) VALUES ($1,$2,1,'sent')`, addr, ipHash)
		if err != nil {
			e.t.Fatal(err)
		}
	}
}

func wantGas(t *testing.T, r gasResp, code int, msg string) {
	t.Helper()
	if r.code != code || !strings.Contains(r.msg, msg) {
		t.Fatalf("mong %d chua %q, nhan %d %q", code, msg, r.code, r.msg)
	}
}

func TestGasDripBodyAuthDisabled(t *testing.T) {
	e := newGasEnv(t, true, nil)
	me := gasAddr(1)
	// 1. JWT trước mọi thứ
	wantGas(t, e.drip("", `{}`), 401, "")
	// 2. thân: trường lạ → 400; `{"x":1}`
	wantGas(t, e.drip(me, `{"x":1}`), 400, "")
	wantGas(t, e.drip(me, `{"to":"`+gasAddr(2)+`"}`), 400, "")
	wantGas(t, e.drip(me, `{"amount":1}`), 400, "")
	wantGas(t, e.drip(me, `[`), 400, "")
	if e.node.postCount() != 0 {
		t.Fatal("thân sai không được gửi giao dịch")
	}
	// thân rỗng và {} được nhận
	e.node.setBal(me, 0)
	if r := e.drip(me, ``); r.code != 200 {
		t.Fatalf("than rong: %d %s", r.code, r.msg)
	}
	if r := e.drip(gasAddr(3), `{}`); r.code != 200 {
		t.Fatalf("than {}: %d %s", r.code, r.msg)
	}
	if r := e.drip(gasAddr(4), "  \n"); r.code != 200 {
		t.Fatalf("than khoang trang: %d %s", r.code, r.msg)
	}

	// 3. vòi tắt: sau thân, trước mọi lời gọi chuỗi
	off := newGasEnv(t, false, nil)
	wantGas(t, off.drip(me, `{}`), 503, gasMsgOff)
	wantGas(t, off.drip(me, `{"x":1}`), 400, "") // thân vẫn kiểm trước
	wantGas(t, off.drip("", `{}`), 401, "")
	if off.node.postCount() != 0 {
		t.Fatal("voi tat khong duoc gui")
	}
}

func TestGasDripBalanceThreshold(t *testing.T) {
	e := newGasEnv(t, true, nil)
	a, b := gasAddr(10), gasAddr(11)
	e.node.setBal(a, 20_000_000)
	r := e.drip(a, `{}`)
	wantGas(t, r, 409, gasMsgNo)
	if e.node.postCount() != 0 || len(e.rows(a)) != 0 {
		t.Fatal("409 khong duoc giu cho han muc hay gui giao dich")
	}
	e.node.setBal(b, 19_999_999)
	r = e.drip(b, `{}`)
	wantGas(t, r, 200, "")
	var d struct {
		TxHash        string `json:"txHash"`
		AmountOctas   int64  `json:"amountOctas"`
		BalanceBefore uint64 `json:"balanceBefore"`
	}
	if err := json.Unmarshal(r.data, &d); err != nil {
		t.Fatal(err)
	}
	if d.AmountOctas != 30_000_000 || d.BalanceBefore != 19_999_999 || !strings.HasPrefix(d.TxHash, "0x") {
		t.Fatalf("than thanh cong sai: %+v", d)
	}
	if got := e.rows(b); len(got) != 1 || got[0] != "sent" {
		t.Fatalf("hang so cai: %v", got)
	}
	if cc := r.hdr.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q", cc)
	}
	// vi chua ton tai (404) = 0 => cap
	wantGas(t, e.drip(gasAddr(12), `{}`), 200, "")
}

// Người nhận luôn là địa chỉ trong JWT, không có đường nào khác.
func TestGasDripRecipientIsAlwaysJWTAddress(t *testing.T) {
	e := newGasEnv(t, true, nil)
	me, other := gasAddr(20), gasAddr(21)
	r := e.do("POST", "/api/gas/drip?to="+other+"&address="+other+"&recipient="+other, me, `{}`,
		map[string]string{"X-Recipient": other, "X-Address": other})
	wantGas(t, r, 200, "")
	e.node.mu.Lock()
	defer e.node.mu.Unlock()
	if len(e.node.posts) != 1 {
		t.Fatalf("posts = %d", len(e.node.posts))
	}
	args := e.node.posts[0]["payload"].(map[string]any)["arguments"].([]any)
	if args[0] != me || args[1] != "30000000" {
		t.Fatalf("arguments = %v, mong [%s 30000000]", args, me)
	}
	if e.node.posts[0]["sender"] != e.a.Tap.Address() {
		t.Fatal("nguoi gui phai la vi voi")
	}
	if got := e.rows(other); len(got) != 0 {
		t.Fatalf("dia chi khac khong duoc co hang so: %v", got)
	}
}

func TestGasDripQuotaAddrIPTotalAndRetryAfter(t *testing.T) {
	ipH := services.GasIPHash(gasSecret, "192.0.2.1", time.Now()) // RemoteAddr mặc định của httptest

	t.Run("theo dia chi 3/ngay", func(t *testing.T) {
		e := newGasEnv(t, true, nil)
		a := gasAddr(30)
		e.seedSent(a, "other-ip", 3)
		r := e.drip(a, `{}`)
		wantGas(t, r, 429, "Ví này đã nhận đủ số lần cấp phí giao dịch trong ngày, thử lại sau")
		secs, err := strconv.Atoi(r.hdr.Get("Retry-After"))
		if err != nil || secs < 1 || secs > 86400 || !strings.HasSuffix(r.msg, fmt.Sprintf("thử lại sau %d giây", secs)) {
			t.Fatalf("Retry-After %q, thong diep %q", r.hdr.Get("Retry-After"), r.msg)
		}
		if e.node.postCount() != 0 {
			t.Fatal("khong duoc gui")
		}
		// 2 lan: van cho cap
		b := gasAddr(31)
		e.seedSent(b, "other-ip", 2)
		wantGas(t, e.drip(b, `{}`), 200, "")
	})
	t.Run("theo IP 10/ngay", func(t *testing.T) {
		e := newGasEnv(t, true, nil)
		for i := 0; i < 10; i++ {
			e.seedSent(gasAddr(100+i), ipH, 1)
		}
		r := e.drip(gasAddr(32), `{}`)
		wantGas(t, r, 429, "Địa chỉ mạng này đã nhận đủ số lần cấp phí giao dịch trong ngày")
		if r.hdr.Get("Retry-After") == "" {
			t.Fatal("thieu Retry-After")
		}
	})
	t.Run("IP 9 van duoc", func(t *testing.T) {
		e := newGasEnv(t, true, nil)
		for i := 0; i < 9; i++ {
			e.seedSent(gasAddr(100+i), ipH, 1)
		}
		wantGas(t, e.drip(gasAddr(33), `{}`), 200, "")
	})
	t.Run("tong 150/ngay", func(t *testing.T) {
		e := newGasEnv(t, true, nil)
		if _, err := e.st.DB.Pool.Exec(context.Background(),
			`INSERT INTO gas_drips (address, ip_hash, amount_octas, status)
			 SELECT 'a'||g, 'h'||g, 1, 'sent' FROM generate_series(1,150) g`); err != nil {
			t.Fatal(err)
		}
		r := e.drip(gasAddr(34), `{}`)
		wantGas(t, r, 429, "Vòi cấp phí giao dịch đã hết lượt trong ngày")
		if r.hdr.Get("Retry-After") == "" {
			t.Fatal("thieu Retry-After")
		}
	})
	t.Run("hang hom qua khong tinh", func(t *testing.T) {
		e := newGasEnv(t, true, nil)
		a := gasAddr(35)
		e.seedSent(a, ipH, 3)
		if _, err := e.st.DB.Pool.Exec(context.Background(), `UPDATE gas_drips SET created_at = now() - interval '2 days'`); err != nil {
			t.Fatal(err)
		}
		wantGas(t, e.drip(a, `{}`), 200, "")
	})
}

func TestGasDripConcurrentSameWalletOnePasses(t *testing.T) {
	e := newGasEnv(t, true, nil)
	me := gasAddr(40)
	started, release := make(chan struct{}), make(chan struct{})
	e.node.hook = func(k int, w http.ResponseWriter) bool {
		if k == 1 {
			close(started)
			<-release
		}
		return false
	}
	var first gasResp
	done := make(chan struct{})
	go func() { first = e.drip(me, `{}`); close(done) }()
	<-started
	r := e.drip(me, `{}`)
	wantGas(t, r, 429, "Ví này đang được cấp phí giao dịch, thử lại sau 10 giây")
	if r.hdr.Get("Retry-After") != "10" {
		t.Fatalf("Retry-After = %q, mong 10", r.hdr.Get("Retry-After"))
	}
	close(release)
	<-done
	wantGas(t, first, 200, "")
	if e.node.postCount() != 1 {
		t.Fatalf("posts = %d, mong 1", e.node.postCount())
	}
}

func TestGasDripTapEmptyAndSendFailureDoNotChargeQuota(t *testing.T) {
	e := newGasEnv(t, true, func(c *config.Config) { c.GasTapPerAddrDay = 1; c.TrustProxyHops = 1 })
	me := gasAddr(50)
	// vòi < FLOOR + amount
	e.node.setBal(e.a.Tap.Address(), 500_000_000+30_000_000-1)
	wantGas(t, e.drip(me, `{}`), 503, gasMsgEmp)
	if got := e.rows(me); len(got) != 1 || got[0] != "failed" {
		t.Fatalf("hang so = %v, mong [failed]", got)
	}
	if e.node.postCount() != 0 {
		t.Fatal("voi can khong duoc gui")
	}
	// đúng ngưỡng: được cấp; hạn mức 1/ngày không bị trừ bởi lần failed
	e.node.setBal(e.a.Tap.Address(), 500_000_000+30_000_000)
	wantGas(t, e.drip(me, `{}`), 200, "")

	// gửi lỗi dứt khoát → 502 + failed
	you := gasAddr(51)
	e.node.hook = func(_ int, w http.ResponseWriter) bool {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"vm_error_code":"INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE"}`))
		return true
	}
	wantGas(t, e.drip(you, `{}`), 502, gasMsgBad)
	if got := e.rows(you); len(got) != 1 || got[0] != "failed" {
		t.Fatalf("hang so = %v, mong [failed]", got)
	}
	e.node.hook = nil
	wantGas(t, e.drip(you, `{}`), 200, "") // failed không trừ hạn mức 1/ngày
	if got := e.rows(you); len(got) != 2 || got[0] != "failed" || got[1] != "sent" {
		t.Fatalf("hang so = %v", got)
	}
}

// Kết quả không rõ (5xx): hàng ở lại pending (chặn ví), không trả hạn mức.
func TestGasDripUnknownOutcomeStaysPending(t *testing.T) {
	e := newGasEnv(t, true, nil)
	me := gasAddr(55)
	e.node.hook = func(_ int, w http.ResponseWriter) bool { w.WriteHeader(503); return true }
	wantGas(t, e.drip(me, `{}`), 502, gasMsgBad)
	if got := e.rows(me); len(got) != 1 || got[0] != "pending" {
		t.Fatalf("hang so = %v, mong [pending]", got)
	}
	wantGas(t, e.drip(me, `{}`), 429, "đang được cấp")
}

func TestGasDripAuditAndHealthAndAdmin(t *testing.T) {
	e := newGasEnv(t, true, nil)
	me := gasAddr(60)
	r := e.drip(me, `{}`)
	wantGas(t, r, 200, "")
	var d struct{ TxHash string }
	_ = json.Unmarshal(r.data, &struct {
		TxHash *string `json:"txHash"`
	}{&d.TxHash})
	var actor, target string
	var detail []byte
	err := e.st.DB.Pool.QueryRow(context.Background(),
		`SELECT actor, target, detail FROM audit_log WHERE action = 'gas.drip'`).Scan(&actor, &target, &detail)
	if err != nil {
		t.Fatal(err)
	}
	var dm map[string]any
	_ = json.Unmarshal(detail, &dm)
	if actor != me || target != d.TxHash || d.TxHash == "" || dm["amountOctas"] != float64(30_000_000) || len(fmt.Sprint(dm["ipHash"])) != 32 || len(dm) != 2 {
		t.Fatalf("audit: actor=%s target=%s detail=%s", actor, target, detail)
	}

	// /api/health: có gasTap, KHÔNG có địa chỉ vòi
	for _, p := range []string{"/api/health", "/health"} {
		req := httptest.NewRequest("GET", p, nil)
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, req)
		body := w.Body.String()
		if strings.Contains(body, e.a.Tap.Address()) || strings.Contains(strings.ToLower(body), `"address"`) {
			t.Fatalf("health lo dia chi voi: %s", body)
		}
		var env struct {
			Data struct {
				GasTap map[string]any `json:"gasTap"`
			} `json:"data"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &env)
		g := env.Data.GasTap
		if g["enabled"] != true || g["amountOctas"] != float64(30_000_000) || g["minBalanceOctas"] != float64(20_000_000) || len(g) != 3 {
			t.Fatalf("%s gasTap = %v", p, g)
		}
	}
	off := newGasEnv(t, false, nil)
	w := httptest.NewRecorder()
	off.h.ServeHTTP(w, httptest.NewRequest("GET", "/api/health", nil))
	if !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatalf("voi tat: %s", w.Body.String())
	}

	// /api/admin/gas-tap cần staff
	wantGas(t, e.do("GET", "/api/admin/gas-tap", "", "", nil), 401, "")
	wantGas(t, e.do("GET", "/api/admin/gas-tap", me, "", nil), 403, "không phải admin đang hoạt động hay thành viên hội đồng")
	ar := e.do("GET", "/api/admin/gas-tap", gasStaff, "", nil)
	wantGas(t, ar, 200, "")
	var ad map[string]any
	_ = json.Unmarshal(ar.data, &ad)
	if ad["enabled"] != true || ad["address"] != e.a.Tap.Address() || ad["balanceOctas"] != float64(2_000_000_000) ||
		ad["dripsToday"] != float64(1) || ad["dailyMax"] != float64(150) || ad["amountOctas"] != float64(30_000_000) ||
		ad["minBalanceOctas"] != float64(20_000_000) || ad["floorOctas"] != float64(500_000_000) {
		t.Fatalf("admin gas-tap = %v", ad)
	}
	offAd := off.do("GET", "/api/admin/gas-tap", gasStaff, "", nil)
	wantGas(t, offAd, 200, "")
	if strings.TrimSpace(string(offAd.data)) != `{"enabled":false}` {
		t.Fatalf("voi tat: %s", offAd.data)
	}
}

// ---------- services ----------

func TestReserveGasDripConcurrentTotalLimit(t *testing.T) {
	e := newGasEnv(t, true, nil)
	const N, total = 40, 5
	lim := services.GasLimits{PerAddr: 100, PerIP: 100, Total: total}
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id, deny, err := e.st.ReserveGasDrip(context.Background(), gasAddr(200+i), "ip", 1, lim)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if deny == "" && id > 0 {
				granted++
			} else if deny != services.GasDenyTotal {
				t.Errorf("deny = %q", deny)
			}
		}(i)
	}
	wg.Wait()
	if granted != total {
		t.Fatalf("giu cho duoc %d, mong dung %d (khoa co van phai chan chay dua)", granted, total)
	}
}

func TestReserveGasDripStalePendingAndMarks(t *testing.T) {
	e := newGasEnv(t, true, nil)
	c := context.Background()
	lim := services.GasLimits{PerAddr: 3, PerIP: 10, Total: 150}
	a := gasAddr(300)
	id, deny, err := e.st.ReserveGasDrip(c, a, "ip", 1, lim)
	if err != nil || deny != "" {
		t.Fatalf("%v %q", err, deny)
	}
	if _, deny, _ := e.st.ReserveGasDrip(c, a, "ip", 1, lim); deny != services.GasDenyPending {
		t.Fatalf("deny = %q, mong pending", deny)
	}
	// 4 phút 59 giây chưa quá hạn; 5 phút 1 giây thì thành failed và ví được cấp lại
	setAge := func(sec int) {
		if _, err := e.st.DB.Pool.Exec(c, `UPDATE gas_drips SET created_at = now() - make_interval(secs => $1) WHERE id = $2`, sec, id); err != nil {
			t.Fatal(err)
		}
	}
	setAge(299 - 5)
	if _, deny, _ := e.st.ReserveGasDrip(c, a, "ip", 1, lim); deny != services.GasDenyPending {
		t.Fatalf("chua qua 5 phut: deny = %q", deny)
	}
	setAge(301)
	id2, deny, err := e.st.ReserveGasDrip(c, a, "ip", 1, lim)
	if err != nil || deny != "" || id2 == id {
		t.Fatalf("qua 5 phut phai giu duoc: %d %q %v", id2, deny, err)
	}
	if got := e.rows(a); len(got) != 2 || got[0] != "failed" || got[1] != "pending" {
		t.Fatalf("hang so = %v", got)
	}
	if err := e.st.MarkGasDripSent(c, id2, "0xaa"); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.st.GasDripsToday(c); n != 1 {
		t.Fatalf("GasDripsToday = %d, mong 1 (failed khong tinh)", n)
	}
	id3, _, _ := e.st.ReserveGasDrip(c, a, "ip", 1, lim)
	if err := e.st.MarkGasDripFailed(c, id3); err != nil {
		t.Fatal(err)
	}
	if got := e.rows(a); got[len(got)-1] != "failed" {
		t.Fatalf("hang so = %v", got)
	}
	// purge: chỉ xoá hàng quá 7 ngày
	if _, err := e.st.DB.Pool.Exec(c, `UPDATE gas_drips SET created_at = now() - interval '8 days' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if n, err := e.st.PurgeOldGasDrips(c, 7); err != nil || n != 1 {
		t.Fatalf("purge = %d %v, mong 1", n, err)
	}
	if got := e.rows(a); len(got) != 2 {
		t.Fatalf("hang so = %v", got)
	}
}

func TestGasIPHash(t *testing.T) {
	d1 := time.Date(2026, 12, 24, 23, 0, 0, 0, time.UTC)
	d2 := d1.Add(2 * time.Hour) // sang ngày UTC kế
	h := services.GasIPHash("s", "1.2.3.4", d1)
	if len(h) != 32 || h != services.GasIPHash("s", "1.2.3.4", d1.Add(time.Minute)) {
		t.Fatalf("hash %q khong on dinh trong ngay", h)
	}
	if h == services.GasIPHash("s", "1.2.3.5", d1) || h == services.GasIPHash("s", "1.2.3.4", d2) || h == services.GasIPHash("t", "1.2.3.4", d1) {
		t.Fatal("hash phai doi theo IP, ngay UTC va khoa")
	}
	if strings.Contains(h, "1.2.3.4") {
		t.Fatal("khong luu IP goc")
	}
}

// Hạn mức tức thời theo IP (bộ nhớ, bùng phát 3) nằm TRƯỚC mọi lời gọi chuỗi / CSDL.
func TestGasDripIPBurstBeforeChain(t *testing.T) {
	// TASK 150.14b: mức tức thời theo IP nay là Limits.GasDripIP (cấu hình), không còn hằng số 3 trong mã.
	e := newGasEnv(t, true, func(c *config.Config) { c.Limits.GasDripIP = config.Rate{PerMin: 6, Burst: 3} })
	for i := 0; i < 3; i++ {
		e.node.setBal(gasAddr(70+i), 20_000_000)
		wantGas(t, e.drip(gasAddr(70+i), `{}`), 409, gasMsgNo)
	}
	// Lần 4 cùng IP: 429 và không còn đọc số dư (đếm lời gọi: dùng ví vòi cạn — nếu chạm chuỗi sẽ ra 409/503).
	r := e.drip(gasAddr(73), `{}`)
	wantGas(t, r, 429, "Quá nhiều yêu cầu, thử lại sau")
	if len(e.rows(gasAddr(73))) != 0 {
		t.Fatal("khong duoc chạm CSDL")
	}
}
