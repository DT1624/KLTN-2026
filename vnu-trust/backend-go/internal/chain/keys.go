package chain

import (
	"context"
	"encoding/json"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Khoá của tài khoản (module key_history). Địa chỉ ví giữ nguyên khi đổi khoá, nên "khoá của địa chỉ
// X" phải hỏi chuỗi, không suy từ địa chỉ được nữa.

const msgKeyUnreadable = "Không đọc được khoá của tài khoản trên chuỗi, thử lại sau"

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

// keyView gọi một view của key_history. Gói v3 luôn có module này nên mọi lỗi là 502 (không còn
// nhánh "gói chưa có module"). Chế độ không phụ thuộc chuỗi (offline) không có chuỗi để hỏi: trả
// offline = true để bên gọi giữ quy tắc suy khoá từ địa chỉ.
func (c *Client) keyView(ctx context.Context, fn string, args ...any) (out []json.RawMessage, offline bool, err error) {
	if c.offline != nil {
		return nil, true, nil
	}
	out, err = c.View(ctx, c.Module("key_history")+"::"+fn, args...)
	if err != nil {
		return nil, false, httpx.Upstream("%s", msgKeyUnreadable)
	}
	return out, false, nil
}

// GetCurrentKey trả khoá hiện hành của địa chỉ; nil, nil chỉ khi VERIFY_ONCHAIN=false.
func (c *Client) GetCurrentKey(ctx context.Context, address string) (*CurrentKey, error) {
	out, offline, err := c.keyView(ctx, "get_current_key", address)
	if err != nil || offline {
		return nil, err
	}
	k := &CurrentKey{}
	if len(out) != 3 || json.Unmarshal(out[0], &k.State) != nil || json.Unmarshal(out[1], &k.PublicKey) != nil ||
		json.Unmarshal(out[2], &k.AuthKey) != nil || len(k.AuthKey) != 66 {
		return nil, httpx.Upstream("%s", msgKeyUnreadable)
	}
	return k, nil
}

// GetKeyHistory trả lịch sử khoá; nil, nil nếu địa chỉ chưa từng đổi khoá (hoặc offline).
func (c *Client) GetKeyHistory(ctx context.Context, address string) ([]KeyPeriod, error) {
	out, offline, err := c.keyView(ctx, "get_key_history", address)
	if err != nil || offline {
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
