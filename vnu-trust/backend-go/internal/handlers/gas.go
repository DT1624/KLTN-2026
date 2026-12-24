package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Vòi phí giao dịch: Aptos testnet không có faucet gọi bằng máy nên giao dịch đầu của ví mới (register_did)
// thiếu gas. Dịch vụ cấp một lượng APT nhỏ cho CHÍNH ví đang đăng nhập. Không có trường người nhận hay số lượng
// ở bất kỳ tầng nào: người nhận luôn là địa chỉ trong JWT, số lượng là cấu hình (không có chuyển token giữa người dùng).

// Mã lỗi nội bộ của vòi (httpx.Error.Code; phong bì JSON chỉ mang thông điệp, giao diện phân biệt bằng mã HTTP + thông điệp).
const (
	codeGasDisabled   = "GAS_TAP_DISABLED"
	codeGasNotNeeded  = "GAS_TAP_NOT_NEEDED"
	codeGasLimit      = "GAS_TAP_LIMIT"
	codeGasEmpty      = "GAS_TAP_EMPTY"
	codeGasSendFailed = "GAS_TAP_SEND_FAILED"
)

// Hạn mức tức thời theo IP và ví (Limits.GasDripIP / GasDrip) chặn bắn dồn trước khi chạm CSDL; hạn mức theo
// ngày nằm ở gas_drips.
const (
	// gasSendTimeout: trần cho cả chuỗi chờ lượt → đọc seq → ký → gửi → chờ lên chuỗi; cộng gasRecordTimeout
	// vẫn phải dưới WriteTimeout 60 s của máy chủ.
	gasSendTimeout = 50 * time.Second
	// gasRecordTimeout: chốt sổ dùng ngữ cảnh riêng để còn ghi được khi gasSendTimeout đã hết.
	gasRecordTimeout = 5 * time.Second
)

func gasErr(status int, code, format string, a ...any) *httpx.Error {
	return &httpx.Error{Status: status, Message: fmt.Sprintf(format, a...), Code: code}
}

// emptyOrNoBody chấp nhận thân rỗng hoặc `{}`; mọi trường khác bị từ chối như các tuyến còn lại.
func emptyOrNoBody(r *http.Request) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		return httpx.BadRequest("Thân yêu cầu không đọc được: %v", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var body struct{}
	return httpx.DecodeJSON(r, &body)
}

// secondsToNextUTCDay: số giây tới 00:00 UTC kế tiếp (tối thiểu 1).
func secondsToNextUTCDay(now time.Time) int {
	n := now.UTC()
	next := time.Date(n.Year(), n.Month(), n.Day()+1, 0, 0, 0, 0, time.UTC)
	return max(1, int(next.Sub(n).Seconds()))
}

// GasDrip cấp phí giao dịch cho chính người đang đăng nhập.
// Thứ tự kiểm (rẻ trước, đắt sau): JWT (middleware) → thân → vòi bật → hạn mức IP (bộ nhớ) → số dư người nhận
// → giữ chỗ hạn mức (CSDL) → số dư vòi → gửi.
func (a *API) GasDrip(w http.ResponseWriter, r *http.Request) error {
	claims := middleware.ClaimsFrom(r.Context())
	if claims == nil {
		return httpx.Unauthorized("")
	}
	if err := emptyOrNoBody(r); err != nil {
		return err
	}
	if a.Tap == nil {
		return gasErr(http.StatusServiceUnavailable, codeGasDisabled,
			"Dịch vụ chưa bật cấp phí giao dịch; hãy xin token ở trang faucet của Aptos testnet rồi thử lại")
	}
	a.gasOnce.Do(func() {
		a.gasLimiter = a.newLimiter(a.Cfg.Limits.GasDripIP)
		a.gasWalletLimiter = a.newLimiter(a.Cfg.Limits.GasDrip)
	})
	if rl := a.gasLimiter; rl != nil && !rl.Allow(r) {
		return httpx.TooMany(rl.RetryAfter(), "Quá nhiều yêu cầu, thử lại sau")
	}
	to, err := chain.NormalizeAddress(claims.Address)
	if err != nil {
		return err
	}
	if rl := a.gasWalletLimiter; rl != nil && !rl.AllowKey(to) {
		return httpx.TooMany(rl.RetryAfter(), "Quá nhiều yêu cầu, thử lại sau")
	}

	// Việc gửi giao dịch không được bỏ dở khi người dùng ngắt kết nối: hàng đã giữ chỗ phải được chốt sent/failed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), gasSendTimeout)
	defer cancel()

	cfg := a.Cfg
	before, err := a.Chain.Balance(ctx, to)
	if err != nil {
		return err
	}
	if before >= uint64(cfg.GasTapMinBalanceOctas) {
		return gasErr(http.StatusConflict, codeGasNotNeeded, "Ví đã đủ phí giao dịch")
	}

	now := time.Now()
	ip := middleware.ClientIP(r, cfg.TrustProxyHops)
	ipHash := services.GasIPHash(cfg.JWTSecret, ip, now)
	id, deny, err := a.Store.ReserveGasDrip(ctx, to, ipHash, cfg.GasTapAmountOctas, services.GasLimits{
		PerAddr: cfg.GasTapPerAddrDay, PerIP: cfg.GasTapPerIPDay, Total: cfg.GasTapDailyMax,
	})
	if err != nil {
		return err
	}
	if deny != "" {
		return gasLimitErr(w, deny, now)
	}

	// Từ đây hàng pending đã tồn tại: mọi lối thoát phải chốt nó (sent / failed), trừ khi kết quả gửi không rõ.
	record := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.WithoutCancel(r.Context()), gasRecordTimeout)
	}
	fail := func() {
		rctx, done := record()
		defer done()
		if err := a.Store.MarkGasDripFailed(rctx, id); err != nil {
			slog.Error("vòi: không đánh dấu failed được lần cấp", "id", id, "err", err)
		}
	}
	amount := uint64(cfg.GasTapAmountOctas)
	// tapBal đã trừ phần các yêu cầu đang chạy giữ, nên song song cũng không xuyên qua sàn.
	tapBal, release, err := a.Tap.Hold(ctx, amount, uint64(cfg.GasTapFloorOctas))
	if err != nil {
		fail()
		return err
	}
	sent := false
	defer func() { release(sent) }()
	if tapBal < uint64(cfg.GasTapFloorOctas)+amount {
		fail()
		slog.Warn("vòi phí giao dịch sắp cạn: cần nạp thêm APT cho ví vòi", "balanceOctas", tapBal,
			"floorOctas", cfg.GasTapFloorOctas, "amountOctas", amount)
		return gasErr(http.StatusServiceUnavailable, codeGasEmpty,
			"Vòi cấp phí giao dịch tạm hết; hãy xin token ở trang faucet của Aptos testnet rồi thử lại")
	}

	txHash, err := a.Tap.Drip(ctx, to, amount)
	if err != nil {
		// Kết quả không rõ: để pending (chặn ví này tới khi quá 5 phút rồi bị dọn thành failed) thay vì trả hạn mức
		// khi giao dịch có thể vẫn lên chuỗi.
		if !errors.Is(err, chain.ErrTapUnknown) {
			fail()
		}
		slog.Warn("vòi: gửi phí giao dịch không thành công", "id", id, "err", err)
		if errors.Is(err, chain.ErrTapBusy) {
			return httpx.Busy(5, "Vòi cấp phí giao dịch đang bận, thử lại sau")
		}
		return gasErr(http.StatusBadGateway, codeGasSendFailed, "Không cấp được phí giao dịch, thử lại sau")
	}
	sent = true
	rctx, done := record()
	defer done()
	if err := a.Store.MarkGasDripSent(rctx, id, txHash); err != nil {
		slog.Error("vòi: không đánh dấu sent được lần cấp", "id", id, "txHash", txHash, "err", err)
	}
	a.Store.Audit(rctx, to, services.AuditGasDrip, &txHash, map[string]any{
		"amountOctas": cfg.GasTapAmountOctas,
		"ipHash":      ipHash,
	})
	httpx.OK(w, http.StatusOK, map[string]any{
		"txHash":        txHash,
		"amountOctas":   cfg.GasTapAmountOctas,
		"balanceBefore": before,
	})
	return nil
}

// gasLimitErr dựng lỗi 429 cho từng lý do từ chối giữ chỗ; Retry-After (giây) tới 00:00 UTC kế tiếp,
// riêng "ví đang được cấp" thì ngắn.
func gasLimitErr(w http.ResponseWriter, deny string, now time.Time) error {
	secs := secondsToNextUTCDay(now)
	var msg string
	switch deny {
	case services.GasDenyPending:
		secs = 10
		msg = "Ví này đang được cấp phí giao dịch"
	case services.GasDenyAddr:
		msg = "Ví này đã nhận đủ số lần cấp phí giao dịch trong ngày"
	case services.GasDenyIP:
		msg = "Địa chỉ mạng này đã nhận đủ số lần cấp phí giao dịch trong ngày"
	default:
		msg = "Vòi cấp phí giao dịch đã hết lượt trong ngày"
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	return gasErr(http.StatusTooManyRequests, codeGasLimit, "%s, thử lại sau %d giây", msg, secs)
}

// AdminGasTap cho quản trị viên xem tình trạng vòi: địa chỉ ví vòi (để nạp thêm), số dư, số lần cấp hôm nay.
func (a *API) AdminGasTap(w http.ResponseWriter, r *http.Request) error {
	cfg := a.Cfg
	if a.Tap == nil {
		httpx.OK(w, http.StatusOK, map[string]any{"enabled": false})
		return nil
	}
	ctx := r.Context()
	// Không đọc được số dư thì báo null (không phải 0): trang quản trị vẫn mở được, không giả làm "vòi cạn".
	var balance any
	if b, err := a.Chain.Balance(ctx, a.Tap.Address()); err != nil {
		slog.Warn("vòi: không đọc được số dư ví vòi", "err", err)
	} else {
		balance = b
	}
	today, err := a.Store.GasDripsToday(ctx)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{
		"enabled":         true,
		"address":         a.Tap.Address(),
		"balanceOctas":    balance,
		"dripsToday":      today,
		"dailyMax":        cfg.GasTapDailyMax,
		"amountOctas":     cfg.GasTapAmountOctas,
		"minBalanceOctas": cfg.GasTapMinBalanceOctas,
		"floorOctas":      cfg.GasTapFloorOctas,
	})
	return nil
}
