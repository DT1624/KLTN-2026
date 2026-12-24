package chain

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"

	"github.com/vnu-trust/backend-go/internal/auth"
)

// Vòi phí giao dịch: ví vòi (khoá do dịch vụ giữ, giá trị thấp, chỉ để trả gas) gửi một lượng APT nhỏ cho
// CHÍNH ví đang đăng nhập bằng 0x1::aptos_account::transfer. Đây là ngoại lệ DUY NHẤT của nguyên tắc
// "dịch vụ không giữ khoá"; không có trường người nhận hay số lượng ở bất kỳ tầng nào gọi vào đây ngoài
// handler, nơi người nhận luôn là địa chỉ trong JWT.
//
// Không dùng encode_submission cho khoá vòi: fullnode ác ý có thể đưa thông điệp của giao dịch KHÁC cho
// vòi ký. Vì vậy BCS được dựng tại chỗ, cho đúng MỘT hình dạng giao dịch.

const (
	// TapMaxGas: đo trên Aptos testnet, chuyển vào ví mới tốn 5.414 đơn vị, lần gửi đầu tiên của ví vòi 10.335.
	// Trần thấp hơn mức cần thì fullnode từ chối ngay (MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS).
	TapMaxGas = 20_000
	// tapMaxGasPrice chặn fullnode báo giá gas phi lý để rút cạn ví vòi (tối đa TapMaxGas × giá mỗi lần).
	tapMaxGasPrice = 1000
	// tapDefaultGasPrice dùng khi /estimate_gas_price lỗi.
	tapDefaultGasPrice = 100
	// tapExpiry: hạn của giao dịch; POST không rõ kết quả thì vòi nguội tới hết hạn này.
	tapExpiry = 60 * time.Second
	// tapWait: thời gian tối đa chờ giao dịch lên chuỗi.
	tapWait    = 30 * time.Second
	tapPollGap = 700 * time.Millisecond
	// tapPollSlow: từ lần thăm dò thứ ba hỏi thưa hơn, để nhiều giao dịch bay không chiếm hết lượt gọi fullnode.
	tapPollSlow = 1500 * time.Millisecond

	// Trần giao dịch bay cùng lúc và hàng đợi khi Limits không đặt.
	tapDefaultInflight = 20
	tapDefaultQueue    = 100
	// tapAdmitWait: chờ lượt tối đa chừng này; quá thì báo bận khi CHƯA gửi gì.
	tapAdmitWait = 10 * time.Second
	// Đệm ngắn giá gas và số dư ví vòi.
	tapPriceTTL   = 10 * time.Second
	tapBalanceTTL = 3 * time.Second

	tapFunction = "0x1::aptos_account::transfer"
)

var (
	// ErrTapCooling: vòi đang nguội sau một lần gửi không rõ kết quả; chưa gửi gì lên chuỗi.
	ErrTapCooling = errors.New("vòi đang nguội sau một giao dịch chưa rõ kết quả")
	// ErrTapUnknown: giao dịch có thể đã được nhận nhưng chưa xác nhận được; vòi nguội tới khi hết hạn.
	ErrTapUnknown = errors.New("giao dịch của vòi chưa rõ kết quả")
	// ErrTapBusy: hết chỗ hoặc chờ lượt quá lâu; chưa gửi gì lên chuỗi.
	ErrTapBusy = errors.New("vòi đang bận")
)

// Tap là ví vòi. Lấy số thứ tự, ký và gửi đi qua một mutex; chờ chốt nằm ngoài khoá. Số thứ tự đọc lại từ
// chuỗi mỗi khi không còn giao dịch bay, chỉ lúc còn giao dịch bay mới dùng bản đếm tại chỗ.
type Tap struct {
	c         *Client
	priv      ed25519.PrivateKey
	pubHex    string
	addr      string
	addrBytes [32]byte

	slots chan struct{} // giao dịch bay cùng lúc
	queue chan struct{} // người chờ chỗ

	// mu: lấy số thứ tự + ký + gửi; nextSeq, price, priceAt chỉ đụng khi giữ mu.
	mu      sync.Mutex
	nextSeq uint64
	price   uint64
	priceAt time.Time

	// st tách khỏi mu để giao dịch đang chờ chốt không phải chờ lượt gửi của người khác.
	st        sync.Mutex
	coolUntil time.Time
	inflight  int
	stale     bool          // bản đếm tại chỗ không còn tin được: chờ hết giao dịch bay rồi đọc lại
	drained   chan struct{} // đóng khi inflight về 0

	balMu sync.Mutex
	bal   uint64
	balAt time.Time
	held  uint64 // tổng lượng các yêu cầu đang chạy giữ
}

// NewTap dựng ví vòi từ seed Ed25519 32 byte dạng hex. Lỗi không bao giờ chứa giá trị khoá.
func NewTap(c *Client, seedHex string) (*Tap, error) {
	seed, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(seedHex), "0x"))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("khoá vòi không phải seed Ed25519 32 byte dạng hex")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	pubHex := "0x" + hex.EncodeToString(pub)
	addr := auth.DeriveAddress(pubHex)
	t := &Tap{c: c, priv: priv, pubHex: pubHex, addr: addr}
	inflight, queue := c.cfg.Limits.TapMaxInflight, c.cfg.Limits.TapMaxQueue
	if inflight <= 0 {
		inflight = tapDefaultInflight
	}
	if queue <= 0 {
		queue = tapDefaultQueue
	}
	t.slots, t.queue = make(chan struct{}, inflight), make(chan struct{}, queue)
	b, err := hex.DecodeString(strings.TrimPrefix(addr, "0x"))
	if err != nil || len(b) != 32 {
		return nil, errors.New("không suy được địa chỉ của khoá vòi")
	}
	copy(t.addrBytes[:], b)
	return t, nil
}

// Address là địa chỉ của ví vòi (0x + 64 hex). Không được lộ ra tuyến công khai.
func (t *Tap) Address() string { return t.addr }

// ---------- BCS (chỉ một hình dạng) ----------

func appendULEB(b []byte, n uint64) []byte {
	for {
		x := byte(n & 0x7f)
		n >>= 7
		if n != 0 {
			b = append(b, x|0x80)
			continue
		}
		return append(b, x)
	}
}

func appendString(b []byte, s string) []byte {
	b = appendULEB(b, uint64(len(s)))
	return append(b, s...)
}

// BuildTapRawTx dựng BCS của RawTransaction với EntryFunction 0x1::aptos_account::transfer(to, amount):
// sender ‖ seq u64 LE ‖ 02 (EntryFunction) ‖ ModuleId(0x1, "aptos_account") ‖ "transfer" ‖ 0 type arg ‖
// 2 đối số (mỗi đối số là vector<u8> có tiền tố độ dài) ‖ max_gas ‖ gas_price ‖ expiration ‖ chain_id.
func BuildTapRawTx(sender, to string, seq, amount, maxGas, gasPrice, expiry uint64, chainID uint8) ([]byte, error) {
	s, err := addrBytes32(sender)
	if err != nil {
		return nil, err
	}
	r, err := addrBytes32(to)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, 160)
	b = append(b, s[:]...)
	b = binary.LittleEndian.AppendUint64(b, seq)
	b = appendULEB(b, 2) // TransactionPayload::EntryFunction
	var one [32]byte
	one[31] = 1
	b = append(b, one[:]...) // địa chỉ module 0x1
	b = appendString(b, "aptos_account")
	b = appendString(b, "transfer")
	b = appendULEB(b, 0) // không có type argument
	b = appendULEB(b, 2) // hai đối số
	b = appendULEB(b, 32)
	b = append(b, r[:]...)
	b = appendULEB(b, 8)
	b = binary.LittleEndian.AppendUint64(b, amount)
	b = binary.LittleEndian.AppendUint64(b, maxGas)
	b = binary.LittleEndian.AppendUint64(b, gasPrice)
	b = binary.LittleEndian.AppendUint64(b, expiry)
	b = append(b, chainID)
	return b, nil
}

// TapSigningMessage = SHA3-256("APTOS::RawTransaction") ‖ BCS(RawTransaction).
func TapSigningMessage(raw []byte) []byte {
	prefix := sha3.Sum256([]byte("APTOS::RawTransaction"))
	out := make([]byte, 0, len(prefix)+len(raw))
	out = append(out, prefix[:]...)
	return append(out, raw...)
}

func addrBytes32(a string) ([32]byte, error) {
	var out [32]byte
	n, err := NormalizeAddress(a)
	if err != nil {
		return out, err
	}
	b, err := hex.DecodeString(strings.TrimPrefix(n, "0x"))
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("địa chỉ không hợp lệ")
	}
	copy(out[:], b)
	return out, nil
}

// ---------- Đọc chuỗi ----------

// Balance đọc số dư APT (octas) của một địa chỉ. Tài khoản chưa tồn tại (404) thì 0.
func (c *Client) Balance(ctx context.Context, addr string) (uint64, error) {
	a, err := NormalizeAddress(addr)
	if err != nil {
		return 0, err
	}
	raw, status, err := c.rpcStatus(ctx, http.MethodGet, "/accounts/"+a+"/balance/0x1::aptos_coin::AptosCoin", nil)
	if err != nil {
		if status == http.StatusNotFound {
			return 0, nil
		}
		return 0, err
	}
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	n, perr := strconv.ParseUint(s, 10, 64)
	if perr != nil {
		return 0, fmt.Errorf("số dư không đọc được: phản hồi fullnode sai định dạng")
	}
	return n, nil
}

func (t *Tap) sequence(ctx context.Context) (uint64, error) {
	raw, err := t.c.rpc(ctx, http.MethodGet, "/accounts/"+t.addr, nil)
	if err != nil {
		return 0, err
	}
	var acc struct {
		Seq string `json:"sequence_number"`
	}
	if err := json.Unmarshal(raw, &acc); err != nil {
		return 0, fmt.Errorf("không đọc được tài khoản vòi: %w", err)
	}
	n, err := strconv.ParseUint(acc.Seq, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("sequence_number của vòi không đọc được")
	}
	return n, nil
}

// gasPrice đệm ngắn giá ước lượng được; gọi khi đang giữ t.mu.
func (t *Tap) gasPrice(ctx context.Context) uint64 {
	if t.price > 0 && time.Since(t.priceAt) < tapPriceTTL {
		return t.price
	}
	raw, err := t.c.rpc(ctx, http.MethodGet, "/estimate_gas_price", nil)
	if err != nil {
		return tapDefaultGasPrice
	}
	var r struct {
		Estimate uint64 `json:"gas_estimate"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Estimate == 0 {
		return tapDefaultGasPrice
	}
	t.price, t.priceAt = min(r.Estimate, tapMaxGasPrice), time.Now()
	return t.price
}

// ---------- Số dư ví vòi ----------

// Hold giữ chỗ `amount` và trả số dư ví vòi đã trừ phần các yêu cầu khác đang giữ, để song song không cùng
// lọt qua sàn. Phải gọi release đúng một lần; sent = giao dịch đã đi. Số dư chỉ được đệm khi còn dư sức cho
// mọi giao dịch bay: gần sàn thì luôn đọc lại (vừa nạp thêm là thấy ngay).
func (t *Tap) Hold(ctx context.Context, amount, floor uint64) (uint64, func(sent bool), error) {
	t.balMu.Lock()
	defer t.balMu.Unlock()
	bal := t.bal
	if t.balAt.IsZero() || time.Since(t.balAt) >= tapBalanceTTL {
		b, err := t.c.Balance(ctx, t.addr)
		if err != nil {
			return 0, nil, err
		}
		bal, t.balAt = b, time.Time{}
		if b >= floor+amount*uint64(cap(t.slots)+1) {
			t.bal, t.balAt = b, time.Now()
		}
	}
	avail := bal - min(bal, t.held)
	t.held += amount
	return avail, func(sent bool) {
		t.balMu.Lock()
		defer t.balMu.Unlock()
		t.held -= amount
		if sent {
			t.bal -= min(t.bal, amount)
		}
	}, nil
}

// ---------- Gửi ----------

// Drip chuyển amount octas từ ví vòi cho `to` và chờ giao dịch lên chuỗi; trả mã giao dịch. Mỗi lần gọi gửi
// tối đa một giao dịch được nhận. POST hết giờ hoặc chờ quá hạn thì KHÔNG gửi lại: trả ErrTapUnknown và vòi
// nguội tới khi giao dịch hết hạn (sau đó seq trên chuỗi là sự thật).
func (t *Tap) Drip(ctx context.Context, to string, amount uint64) (string, error) {
	toN, err := NormalizeAddress(to)
	if err != nil {
		return "", err
	}
	if t.cooling() {
		return "", ErrTapCooling
	}
	chainID := t.c.cfg.ChainID
	if chainID < 0 || chainID > 255 {
		return "", errors.New("chain id ngoài khoảng")
	}
	admit, cancel := context.WithTimeout(ctx, tapAdmitWait)
	defer cancel()
	if !t.acquire(admit) {
		return "", ErrTapBusy
	}
	defer func() { <-t.slots }()

	retried := false
	for {
		s := t.submit(ctx, admit, toN, amount, uint8(chainID))
		switch {
		case s.drain != nil:
			select {
			case <-s.drain:
				continue
			case <-admit.Done():
				return "", ErrTapBusy
			}
		case s.seqMismatch && !retried:
			retried = true
			continue
		case s.err != nil:
			return "", s.err
		}
		defer t.landed()
		return t.await(ctx, s.hash, toN, amount, s.expiry)
	}
}

func (t *Tap) acquire(ctx context.Context) bool {
	select {
	case t.slots <- struct{}{}:
		return true
	default:
	}
	select {
	case t.queue <- struct{}{}:
		defer func() { <-t.queue }()
	default:
		return false
	}
	select {
	case t.slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (t *Tap) cooling() bool {
	t.st.Lock()
	defer t.st.Unlock()
	return time.Now().Before(t.coolUntil)
}

// landed: một giao dịch đã gửi thôi bay (chốt xong hoặc bỏ chờ).
func (t *Tap) landed() {
	t.st.Lock()
	defer t.st.Unlock()
	t.inflight--
	if t.inflight == 0 {
		close(t.drained)
	}
}

// tapSent là kết quả một lượt gửi: đã nhận (hash, expiry), hoặc phải đợi hết giao dịch bay (drain), hoặc lỗi.
type tapSent struct {
	hash        string
	expiry      uint64
	drain       <-chan struct{}
	seqMismatch bool // bị từ chối dứt khoát do số thứ tự lệch: được thử lại
	err         error
}

// submit lấy số thứ tự, ký và gửi MỘT giao dịch.
func (t *Tap) submit(ctx, admit context.Context, to string, amount uint64, chainID uint8) tapSent {
	t.mu.Lock()
	defer t.mu.Unlock()
	if admit.Err() != nil {
		return tapSent{err: ErrTapBusy}
	}
	t.st.Lock()
	cooling, stale, inflight, drained := time.Now().Before(t.coolUntil), t.stale, t.inflight, t.drained
	t.st.Unlock()
	if cooling {
		return tapSent{err: ErrTapCooling}
	}
	if stale && inflight > 0 {
		return tapSent{drain: drained}
	}
	seq := t.nextSeq
	if inflight == 0 {
		n, err := t.sequence(ctx)
		if err != nil {
			return tapSent{err: err}
		}
		seq = n
		t.st.Lock()
		t.stale = false
		t.st.Unlock()
	}
	price := t.gasPrice(ctx)
	expiry := uint64(time.Now().Add(tapExpiry).Unix())
	raw, err := BuildTapRawTx(t.addr, to, seq, amount, TapMaxGas, price, expiry, chainID)
	if err != nil {
		return tapSent{err: err}
	}
	sig := ed25519.Sign(t.priv, TapSigningMessage(raw))
	var body tapSubmit
	body.Sender = t.addr
	body.SequenceNumber = strconv.FormatUint(seq, 10)
	body.MaxGasAmount = strconv.FormatUint(TapMaxGas, 10)
	body.GasUnitPrice = strconv.FormatUint(price, 10)
	body.ExpirationTimestampSecs = strconv.FormatUint(expiry, 10)
	body.Payload = tapPayload{
		Type:          "entry_function_payload",
		Function:      tapFunction,
		TypeArguments: []string{},
		Arguments:     []string{to, strconv.FormatUint(amount, 10)},
	}
	body.Signature = tapSignature{
		Type:      "ed25519_signature",
		PublicKey: t.pubHex,
		Signature: "0x" + hex.EncodeToString(sig),
	}
	resp, status, err := t.c.rpcStatus(ctx, http.MethodPost, "/transactions", body)
	var pend struct {
		Hash string `json:"hash"`
	}
	if err != nil {
		text := strings.ToLower(string(resp))
		if status >= 400 && status < 500 {
			// Bị từ chối dứt khoát: số thứ tự không bị tiêu. Lệch thì đọc lại và thử MỘT lần nữa.
			mismatch := strings.Contains(text, "sequence_number_too_old") || strings.Contains(text, "sequence_number_too_new")
			if mismatch {
				t.st.Lock()
				t.stale = true
				t.st.Unlock()
			}
			return tapSent{seqMismatch: mismatch,
				err: fmt.Errorf("fullnode từ chối giao dịch của vòi (HTTP %d): %s", status, truncate(string(resp), 200))}
		} else {
			// Lỗi mạng, hết giờ hoặc 5xx: giao dịch có thể đã được nhận.
			t.st.Lock()
			t.stale = true
			t.coolUntil = time.Unix(int64(expiry), 0).Add(time.Second)
			slog.Warn("vòi: POST giao dịch không rõ kết quả, vòi nguội tới khi giao dịch hết hạn", "status", status, "err", err)
			t.st.Unlock()
			return tapSent{err: ErrTapUnknown}
		}
	}
	if json.Unmarshal(resp, &pend) != nil || !reTx.MatchString(pend.Hash) {
		t.cool(expiry)
		return tapSent{err: ErrTapUnknown}
	}
	t.nextSeq = seq + 1
	t.st.Lock()
	if t.inflight == 0 {
		t.drained = make(chan struct{})
	}
	t.inflight++
	t.st.Unlock()
	return tapSent{hash: pend.Hash, expiry: expiry}
}

// cool: kết quả không rõ, ngừng gửi tới khi giao dịch hết hạn rồi đọc lại số thứ tự.
func (t *Tap) cool(expiry uint64) {
	t.st.Lock()
	defer t.st.Unlock()
	t.stale = true
	t.coolUntil = time.Unix(int64(expiry), 0).Add(time.Second)
}

// Dạng JSON fullnode nhận cho POST /transactions (giống giao diện gửi, chỉ khác chữ ký do vòi tự ký).
type tapPayload struct {
	Type          string   `json:"type"`
	Function      string   `json:"function"`
	TypeArguments []string `json:"type_arguments"`
	Arguments     []string `json:"arguments"`
}

type tapSignature struct {
	Type      string `json:"type"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type tapSubmit struct {
	Sender                  string       `json:"sender"`
	SequenceNumber          string       `json:"sequence_number"`
	MaxGasAmount            string       `json:"max_gas_amount"`
	GasUnitPrice            string       `json:"gas_unit_price"`
	ExpirationTimestampSecs string       `json:"expiration_timestamp_secs"`
	Payload                 tapPayload   `json:"payload"`
	Signature               tapSignature `json:"signature"`
}

// tapTx là giao dịch đọc lại từ chuỗi; Type phân biệt pending_transaction với giao dịch đã chốt.
type tapTx struct {
	Transaction
	Type string `json:"type"`
}

// await thăm dò tới khi giao dịch được chốt (hoặc quá hạn chờ), rồi đối chiếu thứ đã chốt với thứ đã ký.
func (t *Tap) await(ctx context.Context, hash, to string, amount, expiry uint64) (string, error) {
	deadline := time.Now().Add(tapWait)
	for polls := 1; ; polls++ {
		// 404 (chưa thấy) và lỗi tạm thời đều chỉ là "chưa": cứ thăm dò tiếp tới hạn chờ.
		if raw, _, err := t.c.rpcStatus(ctx, http.MethodGet, "/transactions/by_hash/"+hash, nil); err == nil {
			var tx tapTx
			if json.Unmarshal(raw, &tx) == nil && tx.Type != "" && tx.Type != "pending_transaction" {
				return hash, t.checkCommitted(&tx, to, amount)
			}
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			break
		}
		gap := tapPollGap
		if polls > 2 {
			gap = tapPollSlow
		}
		select {
		case <-ctx.Done():
		case <-time.After(gap):
		}
	}
	t.cool(expiry)
	slog.Warn("vòi: giao dịch chưa được chốt trong hạn chờ, vòi nguội tới khi giao dịch hết hạn", "hash", hash)
	return hash, ErrTapUnknown
}

// checkCommitted: giao dịch đã chốt phải thành công, do ví vòi gửi và đúng hàm, người nhận, số lượng.
func (t *Tap) checkCommitted(tx *tapTx, to string, amount uint64) error {
	if !tx.Success {
		return fmt.Errorf("giao dịch của vòi thất bại trên chuỗi: %s", tx.VMStatus)
	}
	if err := sameAddress(tx.Sender, t.addr); err != nil {
		return fmt.Errorf("giao dịch đã chốt không do ví vòi gửi")
	}
	if err := checkFunction(tx.Payload.Function, tapFunction); err != nil {
		return fmt.Errorf("giao dịch đã chốt không đúng hàm của vòi")
	}
	if err := checkArgs(tx.Payload.Arguments, []Arg{ArgAddress(to), ArgU64(int64(amount))}); err != nil {
		return fmt.Errorf("giao dịch đã chốt không đúng người nhận hoặc số lượng")
	}
	return nil
}
