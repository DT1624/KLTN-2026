package chain

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Hội đồng gốc = tài khoản 0x1::multisig_account làm root (docs/THIET-KE-V3.md mục 2 và 9).
// Dạng dữ liệu lấy từ JSON thật ở tests/fixtures/multisig/.

const (
	multisigPayloadType = "multisig_payload"
	multisigSucceeded   = "0x1::multisig_account::TransactionExecutionSucceeded"
	multisigFailed      = "0x1::multisig_account::TransactionExecutionFailed"

	msgMultisigUnreadable = "Không đọc được hội đồng trên chuỗi, thử lại sau"
)

// ErrNotMultisig: địa chỉ được hỏi không phải tài khoản multisig (root còn là ví đơn). Chỉ trả khi fullnode
// phản hồi ĐÚNG chuỗi lỗi thật (tests/fixtures/multisig/40-view-owners-not-multisig.json): HTTP 400,
// error_code "invalid_input", "major_status: MISSING_DATA", "Failed to borrow global resource from <đúng địa chỉ
// đang hỏi, 64 hex không 0x>", module multisig_account. Mọi lỗi khác (mạng, 5xx, 429, 400 dạng khác, thông điệp
// nhắc địa chỉ khác, JSON hỏng) vẫn là *httpx.Error 502 — không bao giờ được hiểu là "không phải multisig".
var ErrNotMultisig = errors.New("địa chỉ này không phải tài khoản đa chữ ký")

// isNotMultisigResponse kiểm phản hồi view lỗi có đúng là "tài khoản này không có tài nguyên multisig" cho đúng
// địa chỉ addr (64 hex thường, không 0x) không.
func isNotMultisigResponse(status int, body []byte, addr string) bool {
	if status != http.StatusBadRequest {
		return false
	}
	var r struct {
		Message   string `json:"message"`
		ErrorCode string `json:"error_code"`
	}
	if json.Unmarshal(body, &r) != nil || r.ErrorCode != "invalid_input" {
		return false
	}
	return strings.Contains(r.Message, "major_status: MISSING_DATA") &&
		strings.Contains(r.Message, `Failed to borrow global resource from `+addr+`"`) &&
		strings.Contains(r.Message, `Identifier("multisig_account")`)
}

// multisigView gọi một view của multisig_account trên địa chỉ addr (đã chuẩn hoá 0x + 64 hex). Phân biệt
// "không phải multisig" (ErrNotMultisig) với "không đọc được" (502); lỗi không bao giờ được đệm.
func (c *Client) multisigView(ctx context.Context, fn, addr string) ([]json.RawMessage, error) {
	raw, status, err := c.rpcStatus(ctx, http.MethodPost, "/view",
		viewReq{Function: fn, TypeArguments: []string{}, Arguments: []any{addr}})
	if err != nil {
		if isNotMultisigResponse(status, raw, strings.TrimPrefix(addr, "0x")) {
			return nil, ErrNotMultisig
		}
		slog.Warn(msgMultisigUnreadable, "fn", fn, "err", err)
		return nil, httpx.Upstream("%s", msgMultisigUnreadable)
	}
	var out []json.RawMessage
	if json.Unmarshal(raw, &out) != nil {
		slog.Warn(msgMultisigUnreadable, "fn", fn, "err", "phản hồi không phải mảng")
		return nil, httpx.Upstream("%s", msgMultisigUnreadable)
	}
	return out, nil
}

// multisigOwnersFresh đọc danh sách chủ sở hữu, KHÔNG đệm: dùng để chấp nhận giao dịch ghi.
func (c *Client) multisigOwnersFresh(ctx context.Context, multisig string) ([]string, error) {
	addr, err := NormalizeAddress(multisig)
	if err != nil {
		return nil, err
	}
	raw, err := c.multisigView(ctx, "0x1::multisig_account::owners", addr)
	if err != nil {
		return nil, err
	}
	var list []string
	if len(raw) != 1 || json.Unmarshal(raw[0], &list) != nil {
		return nil, httpx.Upstream("%s", msgMultisigUnreadable)
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		a, err := NormalizeAddress(s)
		if err != nil {
			return nil, httpx.Upstream("%s", msgMultisigUnreadable)
		}
		out = append(out, a)
	}
	return out, nil
}

// GetMultisigOwners trả chủ sở hữu (64 hex) của tài khoản multisig, đệm 5 s theo địa chỉ (dùng cho
// đăng nhập: "người đăng nhập ∈ hội đồng"). Offline không có chuỗi nên không ai thuộc hội đồng.
// Địa chỉ không phải multisig → ErrNotMultisig (lỗi không vào đệm: root đổi sang multisig thì thấy ngay).
func (c *Client) GetMultisigOwners(ctx context.Context, multisig string) ([]string, error) {
	if c.offline != nil {
		return []string{}, nil
	}
	addr, err := NormalizeAddress(multisig)
	if err != nil {
		return nil, err
	}
	key := "owners:" + addr
	if v, ok := c.roles.get(key); ok {
		return append([]string{}, v.([]string)...), nil
	}
	owners, err := c.multisigOwnersFresh(ctx, addr)
	if err != nil {
		return nil, err
	}
	c.roles.put(key, owners)
	return append([]string{}, owners...), nil
}

// GetMultisigThreshold trả số chữ ký cần (num_signatures_required). Offline: 0. Địa chỉ không phải multisig →
// ErrNotMultisig.
func (c *Client) GetMultisigThreshold(ctx context.Context, multisig string) (int, error) {
	if c.offline != nil {
		return 0, nil
	}
	addr, err := NormalizeAddress(multisig)
	if err != nil {
		return 0, err
	}
	raw, err := c.multisigView(ctx, "0x1::multisig_account::num_signatures_required", addr)
	if err != nil {
		return 0, err
	}
	if len(raw) != 1 {
		return 0, httpx.Upstream("%s", msgMultisigUnreadable)
	}
	n, ok := jsonInt(raw[0])
	if !ok {
		return 0, httpx.Upstream("%s", msgMultisigUnreadable)
	}
	return int(n), nil
}

// VerifyMultisigTx kiểm một giao dịch THỰC THI của hội đồng (THIET-KE §9) trên giao dịch ĐÃ đọc (tx == nil: chưa
// thấy trên chuỗi), để tầng gọi đọc giao dịch một lần rồi chọn đường (readRoutedTx). Thứ tự rẻ trước, đắt sau (các lời gọi chuỗi để cuối):
//  1. giao dịch có thật và success (success chưa đủ: lỗi bên trong vẫn cho success = true, bước 4);
//  2. payload.type == multisig_payload và transaction_payload != nil (thực thi không kèm payload thì
//     hàm chỉ có trong sự kiện BCS, dịch vụ không giải nên từ chối);
//  3. sender == actor (người đăng nhập);
//  4. có TransactionExecutionSucceeded của đúng tài khoản multisig, executor == actor, và KHÔNG có
//     TransactionExecutionFailed;
//  5. hàm + tham số của payload khớp (cùng bộ kiểm với VerifyTransactionArgs);
//  6. từ CHUỖI: root hiện tại là tài khoản multisig (còn là ví đơn thì 400), multisig_address == root, và
//     actor ∈ owners(root).
func (c *Client) VerifyMultisigTx(ctx context.Context, tx *Transaction, expectedFn, actor string, args []Arg) (*Transaction, error) {
	if tx == nil {
		return nil, httpx.BadRequest("Không tìm thấy giao dịch này trên chuỗi")
	}
	if !tx.Success {
		return nil, httpx.BadRequest("Giao dịch thất bại trên chuỗi: %s", tx.VMStatus)
	}
	if tx.Payload.Type != multisigPayloadType {
		return nil, httpx.BadRequest("Đây không phải giao dịch thực thi của hội đồng (cần multisig_payload, nhận %q)", tx.Payload.Type)
	}
	inner := tx.Payload.TransactionPayload
	if inner == nil {
		return nil, httpx.BadRequest("Giao dịch thực thi của hội đồng không kèm payload tường minh (transaction_payload rỗng); hãy thực thi kèm payload")
	}
	ms, err := NormalizeAddress(tx.Payload.MultisigAddress)
	if err != nil {
		return nil, httpx.BadRequest("Giao dịch hội đồng thiếu địa chỉ multisig hợp lệ")
	}
	if err := sameAddress(tx.Sender, actor); err != nil {
		return nil, err
	}
	// Lỗi bên trong chỉ để lại sự kiện Failed, giao dịch ngoài vẫn success = true (spike R3).
	if FindEvent(tx, multisigFailed) != nil {
		return nil, httpx.BadRequest("Lời gọi bên trong giao dịch hội đồng đã thất bại trên chuỗi (TransactionExecutionFailed)")
	}
	ok := FindEvent(tx, multisigSucceeded)
	if ok == nil {
		return nil, httpx.BadRequest("Giao dịch hội đồng không có sự kiện TransactionExecutionSucceeded")
	}
	r := &evReader{name: "TransactionExecutionSucceeded", d: ok}
	evMS, evExec := r.addr("multisig_account"), r.addr("executor")
	if r.err != nil {
		return nil, r.err
	}
	if evMS != ms {
		return nil, httpx.BadRequest("Sự kiện thực thi thuộc tài khoản multisig khác với payload")
	}
	if err := sameAddress(evExec, actor); err != nil {
		return nil, httpx.BadRequest("Người thực thi trong sự kiện không khớp với tài khoản đang đăng nhập")
	}
	if err := checkFunction(inner.Function, expectedFn); err != nil {
		return nil, err
	}
	if err := checkArgs(inner.Arguments, args); err != nil {
		return nil, err
	}
	rootRaw, err := c.GetRootAdmin(ctx)
	if err != nil {
		return nil, err
	}
	root, err := NormalizeAddress(rootRaw)
	if err != nil {
		return nil, httpx.BadRequest("Tài khoản multisig của giao dịch không phải root hiện tại trên chuỗi")
	}
	// owners(root) trước: root còn là ví đơn thì không có hội đồng nào để thực thi (thông điệp riêng, ưu tiên
	// hơn "không phải root hiện tại").
	owners, err := c.multisigOwnersFresh(ctx, root)
	if errors.Is(err, ErrNotMultisig) {
		return nil, httpx.BadRequest("Giao dịch hội đồng không có hiệu lực: root hiện tại không phải tài khoản đa chữ ký (root còn là ví đơn)")
	}
	if err != nil {
		return nil, err
	}
	if root != ms {
		return nil, httpx.BadRequest("Tài khoản multisig của giao dịch không phải root hiện tại trên chuỗi")
	}
	me, err := NormalizeAddress(actor)
	if err != nil {
		return nil, err
	}
	in := false
	for _, o := range owners {
		if o == me {
			in = true
			break
		}
	}
	if !in {
		return nil, httpx.BadRequest("Người gửi giao dịch không thuộc hội đồng trên chuỗi")
	}
	c.invalidateCaches()
	return tx, nil
}
