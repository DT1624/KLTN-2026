// Package chain đọc dữ liệu từ fullnode Aptos và xác minh giao dịch.
package chain

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

const (
	// maxConcurrentRPC giới hạn số yêu cầu đồng thời tới fullnode (mọi lời gọi qua rpc).
	maxConcurrentRPC = 4
	// maxAttempts là tổng số lần gọi (1 + 2 lần thử lại) cho yêu cầu đọc; khớp RETRY_MAX_ATTEMPTS bên TS.
	maxAttempts = 3
	// maxRetryAfter: Retry-After lớn hơn mức này bị chặn xuống mức này rồi vẫn thử lại.
	maxRetryAfter = 2 * time.Second
	// maxRetryWait: tổng thời gian chờ thêm tối đa cho mọi lần thử lại.
	maxRetryWait = 3 * time.Second
)

// retryBackoff là thời gian chờ mặc định khi không có Retry-After.
var retryBackoff = [2]time.Duration{300 * time.Millisecond, 900 * time.Millisecond}

// isTransientNetErr: lỗi mạng tạm thời đáng thử lại (tương đương ECONNRESET/ETIMEDOUT/EAI_AGAIN bên TS).
func isTransientNetErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return dns.IsTemporary || dns.IsTimeout
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type Client struct {
	cfg     *config.Config
	http    *http.Client
	offline *offlineDB
	sem     chan struct{}
	// identities / roles: đệm ngắn theo địa chỉ cho get_identity và get_roles (xem cache.go).
	identities ttlCache
	roles      ttlCache
	// lastLive: số đọc được gần nhất của LiveIssuedStrict, chỉ để đỡ khi fullnode lỗi.
	lastLive lastCounts
}

func New(cfg *config.Config) *Client {
	c := &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: 20 * time.Second},
		sem:  make(chan struct{}, maxConcurrentRPC),
	}
	c.identities.max, c.roles.max = cfg.Limits.ChainCacheMaxEntries, cfg.Limits.ChainCacheMaxEntries
	return c
}

func (c *Client) Module(name string) string { return c.cfg.ContractAddress + "::" + name }

// retryable: chỉ yêu cầu ĐỌC — GET, và POST /view. Không bao giờ thử lại ghi.
func retryable(method, path string) bool {
	return method == http.MethodGet || (method == http.MethodPost && path == "/view")
}

func (c *Client) rpc(ctx context.Context, method, path string, body any) ([]byte, error) {
	raw, _, err := c.rpcStatus(ctx, method, path, body)
	return raw, err
}

// rpcStatus như rpc, thêm mã HTTP của lần gọi cuối (0 nếu lỗi mạng) và thân phản hồi cả khi lỗi — để phân loại
// được một số lỗi 400 có nghĩa (vd. view trên tài khoản không phải multisig, xem multisig.go).
func (c *Client) rpcStatus(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		payload = b
	}
	canRetry := retryable(method, path)
	var waited time.Duration
	for attempt := 0; ; attempt++ {
		raw, status, retryAfter, transient, err := c.rpcOnce(ctx, method, path, payload)
		if err == nil || !canRetry || attempt+1 >= maxAttempts || ctx.Err() != nil ||
			!(transient || ((status == 429 || status == 503) && waited < maxRetryWait)) {
			return raw, status, err
		}
		wait := retryBackoff[min(attempt, len(retryBackoff)-1)]
		if retryAfter > 0 {
			wait = min(retryAfter, maxRetryAfter)
		}
		wait += time.Duration(rand.Intn(100)) * time.Millisecond
		wait = min(wait, maxRetryWait-waited)
		waited += wait
		slog.Warn("fullnode báo quá tải hoặc lỗi mạng tạm thời, thử lại", "status", status, "path", path, "attempt", attempt+1, "wait", wait)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return raw, status, err
		case <-t.C:
		}
	}
}

// rpcOnce thực hiện đúng một lần gọi, giữ semaphore chung trong lúc gọi. Trả thêm
// mã trạng thái HTTP (0 nếu lỗi mạng), Retry-After (0 nếu không có) và cờ lỗi mạng tạm thời.
func (c *Client) rpcOnce(ctx context.Context, method, path string, payload []byte) ([]byte, int, time.Duration, bool, error) {
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		slog.Warn("fullnode: hết hạn/huỷ khi chờ lượt gọi", "path", path, "err", ctx.Err())
		return nil, 0, 0, false, httpx.Upstream("Không gọi được fullnode, thử lại sau")
	}
	var rdr io.Reader
	if payload != nil {
		rdr = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.ChainFullnode+path, rdr)
	if err != nil {
		return nil, 0, 0, false, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Mọi lời gọi của Client chỉ đi tới CHAIN_FULLNODE nên gắn khoá API ở đây một lần.
	if k := c.cfg.ChainAPIKey.Reveal(); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	res, err := c.http.Do(req)
	if err != nil {
		// Chi tiết (có cả URL fullnode) chỉ vào log, không trả cho client.
		slog.Warn("fullnode: lỗi mạng", "path", path, "err", err)
		return nil, 0, 0, isTransientNetErr(err), httpx.Upstream("Không gọi được fullnode, thử lại sau")
	}
	defer res.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, res.StatusCode, 0, false, httpx.Upstream("Không đọc được phản hồi fullnode: %v", err)
	}
	if res.StatusCode >= 400 {
		var ra time.Duration
		if s, perr := strconv.Atoi(strings.TrimSpace(res.Header.Get("Retry-After"))); perr == nil && s > 0 {
			ra = time.Duration(s) * time.Second
		}
		return raw, res.StatusCode, ra, false, httpx.Upstream("Fullnode trả %d", res.StatusCode)
	}
	return raw, res.StatusCode, 0, false, nil
}

type viewReq struct {
	Function      string   `json:"function"`
	TypeArguments []string `json:"type_arguments"`
	Arguments     []any    `json:"arguments"`
}

// View gọi một hàm #[view] của contract.
func (c *Client) View(ctx context.Context, fn string, args ...any) ([]json.RawMessage, error) {
	if args == nil {
		args = []any{}
	}
	raw, err := c.rpc(ctx, http.MethodPost, "/view", viewReq{Function: fn, TypeArguments: []string{}, Arguments: args})
	if err != nil {
		return nil, err
	}
	var out []json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, httpx.Upstream("Phản hồi view không đúng định dạng: %s", truncate(string(raw), 200))
	}
	return out, nil
}

// ViewOrNil nuốt lỗi abort của contract — nhiều view abort khi không tìm thấy,
// trong khi tầng nghiệp vụ chỉ cần biết "không có".
func (c *Client) ViewOrNil(ctx context.Context, fn string, args ...any) []json.RawMessage {
	out, err := c.View(ctx, fn, args...)
	if err != nil {
		slog.Debug("view trả lỗi, coi như không có dữ liệu", "fn", fn, "err", err)
		return nil
	}
	return out
}

type Transaction struct {
	Hash     string    `json:"hash"`
	Success  bool      `json:"success"`
	VMStatus string    `json:"vm_status"`
	Sender   string    `json:"sender"`
	Version  string    `json:"version"`
	Payload  TxPayload `json:"payload"`
	Events   []struct {
		Type string         `json:"type"`
		Data map[string]any `json:"data"`
	} `json:"events"`
}

// TxPayload là payload của giao dịch: entry_function_payload thường, hoặc multisig_payload
// (giao dịch THỰC THI của hội đồng).
type TxPayload struct {
	Type      string `json:"type"`
	Function  string `json:"function"`
	Arguments []any  `json:"arguments"`
	// Chỉ có ở multisig_payload.
	MultisigAddress string `json:"multisig_address"`
	// nil khi thực thi không kèm payload (fullnode trả null): khi đó hàm chỉ có trong sự kiện
	// dạng BCS, dịch vụ không giải BCS nên từ chối.
	TransactionPayload *InnerPayload `json:"transaction_payload"`
}

// InnerPayload là lời gọi hàm nằm trong giao dịch thực thi multisig.
type InnerPayload struct {
	Function      string   `json:"function"`
	TypeArguments []string `json:"type_arguments"`
	Arguments     []any    `json:"arguments"`
}

// Arg là kỳ vọng cho một tham số của hàm entry (bỏ qua signer). Kind rỗng = không kiểm.
// Fullnode trả address dạng rút gọn, u64 dạng chuỗi thập phân, u8 dạng số, vector<u8> dạng hex.
type Arg struct{ Kind, Val string }

func ArgAddress(a string) Arg { return Arg{"address", a} }
func ArgU64(n int64) Arg      { return Arg{"u64", strconv.FormatInt(n, 10)} }
func ArgBytes(h string) Arg   { return Arg{"bytes", h} }

// ArgU8 là mã lý do u8 0..8 của các hàm đổi trạng thái. Fullnode trả u8 dạng số JSON (khác u64 là chuỗi);
// argMatches nhận cả chuỗi thập phân để không phụ thuộc phiên bản fullnode.
func ArgU8(n int) Arg { return Arg{"u8", strconv.Itoa(n)} }

// ArgU64s là vector<u64>: fullnode trả mảng chuỗi thập phân; so đúng thứ tự, đúng độ dài.
func ArgU64s(ns []int64) Arg {
	parts := make([]string, len(ns))
	for i, n := range ns {
		parts[i] = strconv.FormatInt(n, 10)
	}
	return Arg{"u64s", strings.Join(parts, ",")}
}

func argMatches(actual any, want Arg) bool {
	if want.Kind == "u64s" {
		arr, ok := actual.([]any)
		if !ok {
			return false
		}
		got := make([]string, len(arr))
		for i, v := range arr {
			s, ok := v.(string)
			if !ok {
				return false
			}
			got[i] = s
		}
		return strings.Join(got, ",") == want.Val
	}
	if want.Kind == "u8" {
		switch v := actual.(type) {
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64) == want.Val
		case string:
			return v == want.Val
		}
		return false
	}
	s, ok := actual.(string)
	if !ok {
		return false
	}
	switch want.Kind {
	case "address":
		a, err1 := NormalizeAddress(s)
		b, err2 := NormalizeAddress(want.Val)
		return err1 == nil && err2 == nil && a == b
	case "u64":
		return s == want.Val
	default:
		return strings.EqualFold(s, want.Val)
	}
}

// NormalizeMoveID đưa "địa_chỉ::module::tên" về địa chỉ đầy đủ 64 hex. Fullnode in
// địa chỉ module ở dạng RÚT GỌN — gói tại 0x0ede7f… hiện ra là
// "0xede7f…::did_registry::register_did" — nên so chuỗi trực tiếp với tên dựng từ
// CONTRACT_ADDRESS đầy đủ thì mọi giao dịch thật đều bị từ chối (S-04).
func NormalizeMoveID(id string) string {
	parts := strings.Split(id, "::")
	if len(parts) < 2 {
		return id
	}
	a, err := NormalizeAddress(parts[0])
	if err != nil {
		return id
	}
	parts[0] = a
	return strings.Join(parts, "::")
}

// FindEvent trả dữ liệu của sự kiện đầu tiên có kiểu khớp (sau chuẩn hoá địa chỉ).
func FindEvent(tx *Transaction, typ string) map[string]any {
	if tx == nil {
		return nil
	}
	want := NormalizeMoveID(typ)
	for _, e := range tx.Events {
		if NormalizeMoveID(e.Type) == want {
			return e.Data
		}
	}
	return nil
}

var reTx = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)

func (c *Client) GetTransaction(ctx context.Context, hash string) (*Transaction, error) {
	if !reTx.MatchString(hash) {
		return nil, httpx.BadRequest("txHash không đúng định dạng (cần 0x + 64 ký tự hex)")
	}
	raw, status, err := c.rpcStatus(ctx, http.MethodGet, "/transactions/by_hash/"+hash, nil)
	if err != nil {
		if status == http.StatusNotFound {
			return nil, nil // fullnode chưa thấy giao dịch (transaction_not_found)
		}
		// 429 sau khi hết thử lại, 5xx, lỗi mạng: "không đọc được chuỗi" (502), không bao giờ là "không tìm thấy".
		return nil, err
	}
	var tx Transaction
	if err := json.Unmarshal(raw, &tx); err != nil {
		return nil, httpx.Upstream("Không đọc được giao dịch trên chuỗi: phản hồi fullnode sai định dạng")
	}
	return &tx, nil
}

// VerifyTransactionArgs kiểm giao dịch có thật, thành công, đúng hàm, đúng người gửi và tham số khớp
// đúng bản ghi đang ghi (S-02). Trả về giao dịch để đọc sự kiện; trả nil khi
// VERIFY_ONCHAIN=false (không có giao dịch nào được đọc).
func (c *Client) VerifyTransactionArgs(ctx context.Context, hash, expectedFn, expectedSender string, args []Arg) (*Transaction, error) {
	if !c.cfg.VerifyOnChain {
		slog.Warn("VERIFY_ONCHAIN=false — BỎ QUA xác minh giao dịch", "hash", hash)
		return nil, nil
	}
	tx, err := c.GetTransaction(ctx, hash)
	if err != nil {
		return nil, err
	}
	return c.VerifyTxArgs(tx, expectedFn, expectedSender, args)
}

// VerifyTxArgs là lõi của VerifyTransactionArgs trên giao dịch ĐÃ đọc (tx == nil: chưa thấy trên chuỗi), để tầng
// gọi đọc giao dịch một lần rồi chọn đường (thường hay multisig) mà không đọc lại. Cùng thứ tự kiểm và thông điệp.
func (c *Client) VerifyTxArgs(tx *Transaction, expectedFn, expectedSender string, args []Arg) (*Transaction, error) {
	if tx == nil {
		return nil, httpx.BadRequest("Không tìm thấy giao dịch này trên chuỗi")
	}
	if !tx.Success {
		return nil, httpx.BadRequest("Giao dịch thất bại trên chuỗi: %s", tx.VMStatus)
	}
	if err := checkFunction(tx.Payload.Function, expectedFn); err != nil {
		return nil, err
	}
	if err := sameAddress(tx.Sender, expectedSender); err != nil {
		return nil, err
	}
	if err := checkArgs(tx.Payload.Arguments, args); err != nil {
		return nil, err
	}
	// Giao dịch ghi đã được chấp nhận: trạng thái trên chuỗi đổi, bỏ đệm quyền/định danh.
	c.invalidateCaches()
	return tx, nil
}

// checkFunction, sameAddress, checkArgs là ba phép kiểm của một giao dịch ghi, dùng chung cho giao
// dịch thường và lời gọi lồng trong giao dịch thực thi multisig (cùng thông điệp lỗi).
func checkFunction(fn, expectedFn string) error {
	if fn == "" || NormalizeMoveID(fn) != NormalizeMoveID(expectedFn) {
		return httpx.BadRequest("Giao dịch gọi hàm %q, cần %q", fn, expectedFn)
	}
	return nil
}

func checkArgs(actualArgs []any, args []Arg) error {
	for i, a := range args {
		if a.Kind == "" {
			continue
		}
		var actual any
		if i < len(actualArgs) {
			actual = actualArgs[i]
		}
		if !argMatches(actual, a) {
			return httpx.BadRequest("Tham số thứ %d của giao dịch không khớp dữ liệu đang ghi", i+1)
		}
	}
	return nil
}

// sameAddress: người gửi giao dịch phải đúng tài khoản đang đăng nhập (so sau khi chuẩn hoá).
func sameAddress(gotAddr, wantAddr string) error {
	got, err := NormalizeAddress(gotAddr)
	if err != nil {
		return err
	}
	want, err := NormalizeAddress(wantAddr)
	if err != nil {
		return err
	}
	if got != want {
		return httpx.BadRequest("Người gửi giao dịch không khớp với tài khoản đang đăng nhập")
	}
	return nil
}

// NormalizeAddress đưa địa chỉ về dạng 0x + 64 hex chữ thường.
// Fullnode có thể trả dạng đã rút gọn số 0 đầu (0x1) còn client gửi dạng đầy đủ,
// nên so sánh chuỗi trực tiếp sẽ sai.
func NormalizeAddress(addr string) (string, error) {
	// Hạ chữ thường TRƯỚC rồi mới cắt tiền tố, nếu không "0X1" sẽ lọt qua với
	// tiền tố còn nguyên và hỏng ở bước giải mã hex. Bản TypeScript cũng làm
	// theo thứ tự này, hai backend phải hành xử giống nhau.
	h := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(addr)), "0x")
	if h == "" || len(h) > 64 {
		return "", httpx.BadRequest("Địa chỉ không hợp lệ: %s", addr)
	}
	if _, err := hex.DecodeString(pad(h)); err != nil {
		return "", httpx.BadRequest("Địa chỉ không hợp lệ: %s", addr)
	}
	return "0x" + pad(h), nil
}

func pad(h string) string {
	if len(h)%2 == 1 {
		h = "0" + h
	}
	return strings.Repeat("0", 64-len(h)) + h
}

// UTF8ToHex — fullnode nhận tham số vector<u8> dưới dạng CHUỖI HEX, không phải
// mảng số. Truyền mảng sẽ bị từ chối với "expect string<hex>".
func UTF8ToHex(s string) string { return "0x" + hex.EncodeToString([]byte(s)) }

func HexToUTF8(h string) string {
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil {
		return ""
	}
	return string(b)
}

type Health struct {
	ChainID       int    `json:"chain_id"`
	LedgerVersion string `json:"ledger_version"`
}

func (c *Client) Health(ctx context.Context) (*Health, error) {
	raw, err := c.rpc(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return nil, err
	}
	var h Health
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, httpx.Upstream("Không đọc được thông tin fullnode")
	}
	if h.ChainID != c.cfg.ChainID {
		slog.Warn("CHAIN_ID trong cấu hình không khớp fullnode — giao dịch sẽ bị từ chối BAD_CHAIN_ID",
			"expected", c.cfg.ChainID, "actual", h.ChainID)
	}
	return &h, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
