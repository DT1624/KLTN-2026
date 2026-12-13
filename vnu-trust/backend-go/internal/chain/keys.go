package chain

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Khoá của tài khoản (module key_history). Địa chỉ ví giữ nguyên khi đổi khoá, nên "khoá của địa chỉ
// X" phải hỏi chuỗi, không suy từ địa chỉ được nữa.

const msgKeyUnreadable = "Không đọc được khoá của tài khoản trên chuỗi, thử lại sau"

// keyHistoryRecheck: gói chưa có module key_history thì nhớ chừng này rồi mới hỏi lại, để gói cũ
// không tốn thêm một lời gọi hỏng cho mỗi lần đăng nhập.
const keyHistoryRecheck = 10 * time.Minute

// reFunctionMissing khớp hai thông điệp THẬT của fullnode khi gói chưa có module hoặc hàm (xem
// frontend/tests/real-fullnode-errors.ts). Lỗi khác KHÔNG được coi là thiếu hàm.
var reFunctionMissing = regexp.MustCompile(`ModuleId \{[\s\S]{0,300}?\} can't be found|could not find (?:entry |view )?function by`)

// CurrentKey là kết quả key_history::get_current_key.
type CurrentKey struct {
	// State: 0 khoá gốc (suy ra địa chỉ), 1 khớp lịch sử, 2 đã đổi ngoài module.
	State     int
	PublicKey string
	// AuthKey: khoá xác thực thật trên chuỗi = SHA3-256(khoá công khai ‖ 0x00).
	AuthKey string
}

// KeyPeriod là một khoảng của key_history::get_key_history; To = 0: đang dùng.
type KeyPeriod struct {
	PublicKey string
	From, To  int64
	Exact     bool
}

// keyView gọi một view của key_history. supported = false: gói chưa có module, hoặc chế độ không
// phụ thuộc chuỗi; khi đó bên gọi giữ quy tắc cũ. Mọi lỗi khác là 502.
func (c *Client) keyView(ctx context.Context, fn string, args ...any) (out []json.RawMessage, supported bool, err error) {
	if c.offline != nil || time.Now().UnixNano() < c.keyHistoryMissingUntil.Load() {
		return nil, false, nil
	}
	raw, err := c.rpc(ctx, http.MethodPost, "/view",
		viewReq{Function: c.Module("key_history") + "::" + fn, TypeArguments: []string{}, Arguments: args})
	if err != nil {
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &e) == nil && reFunctionMissing.MatchString(e.Message) {
			c.keyHistoryMissingUntil.Store(time.Now().Add(keyHistoryRecheck).UnixNano())
			return nil, false, nil
		}
		return nil, true, httpx.Upstream("%s", msgKeyUnreadable)
	}
	if json.Unmarshal(raw, &out) != nil {
		return nil, true, httpx.Upstream("%s", msgKeyUnreadable)
	}
	return out, true, nil
}

// GetCurrentKey trả khoá hiện hành của địa chỉ; nil, nil nếu gói chưa có module.
func (c *Client) GetCurrentKey(ctx context.Context, address string) (*CurrentKey, error) {
	out, supported, err := c.keyView(ctx, "get_current_key", address)
	if err != nil || !supported {
		return nil, err
	}
	k := &CurrentKey{}
	if len(out) != 3 || json.Unmarshal(out[0], &k.State) != nil || json.Unmarshal(out[1], &k.PublicKey) != nil ||
		json.Unmarshal(out[2], &k.AuthKey) != nil || len(k.AuthKey) != 66 {
		return nil, httpx.Upstream("%s", msgKeyUnreadable)
	}
	return k, nil
}

// GetKeyHistory trả lịch sử khoá; nil, nil nếu gói chưa có module hoặc địa chỉ chưa từng đổi khoá.
func (c *Client) GetKeyHistory(ctx context.Context, address string) ([]KeyPeriod, error) {
	out, supported, err := c.keyView(ctx, "get_key_history", address)
	if err != nil || !supported {
		return nil, err
	}
	var rows []struct {
		PublicKey string          `json:"public_key"`
		From      json.RawMessage `json:"from"`
		To        json.RawMessage `json:"to"`
		Exact     bool            `json:"exact"`
	}
	if len(out) != 1 || json.Unmarshal(out[0], &rows) != nil {
		return nil, httpx.Upstream("%s", msgKeyUnreadable)
	}
	var hist []KeyPeriod
	for _, r := range rows {
		from, ok1 := jsonInt(r.From)
		to, ok2 := jsonInt(r.To)
		if !ok1 || !ok2 {
			return nil, httpx.Upstream("%s", msgKeyUnreadable)
		}
		hist = append(hist, KeyPeriod{PublicKey: r.PublicKey, From: from, To: to, Exact: r.Exact})
	}
	return hist, nil
}
