package handlers

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// confirmLoginKey quyết định khoá `pub` (đã ký đúng challenge) có được đăng nhập vào e không:
//   - chuỗi trả lời: CHỈ khoá hiện hành được vào, kể cả khi chỉ mục còn ghi khoá cũ; khoá mới thì
//     cập nhật chỉ mục (nhờ vậy mọi phiên mở bằng khoá cũ hết hiệu lực, xem middleware.RequireAuth).
//     Khoá hiện hành lấy từ get_identity đọc tươi, kết quả ghi vào đệm cho resolveRole và /auth/me dùng lại;
//   - không đọc được chuỗi: khoá đã ghi danh (đã được xác nhận ở lần trước) vẫn vào được như trước,
//     khoá khác thì từ chối vì chưa xác nhận được;
//   - chế độ không nối chuỗi (VERIFY_ONCHAIN=false): chỉ khoá đã ghi danh.
func (a *API) confirmLoginKey(ctx context.Context, e *db.Entity, pub string) error {
	known := strings.EqualFold(pub, e.PublicKeyHex)
	if a.Chain.Offline() {
		if known {
			return nil
		}
		return httpx.Unauthorized("Chữ ký không hợp lệ")
	}
	// Đọc TƯƠI (bỏ đệm, ghi lại vào đệm): đổi khoá gửi thẳng fullnode không xoá đệm, đọc cũ là lỗ hổng.
	id, err := a.Chain.GetIdentityFresh(ctx, e.Address)
	if err == nil && len(id.AuthKey) != 66 {
		err = httpx.Upstream("Không đọc được khoá của tài khoản trên chuỗi, thử lại sau")
	}
	if err != nil {
		if known {
			slog.Warn("đăng nhập: không đọc được khoá hiện hành, dùng khoá đã ghi danh", "err", err)
			return nil
		}
		return err
	}
	if auth.DeriveAddress(pub) != strings.ToLower(id.AuthKey) {
		return httpx.Unauthorized("Khoá này đã được thay: hãy mở ví bằng khoá mới")
	}
	if known {
		return nil
	}
	if err := a.Store.UpdateEntityKey(ctx, e.Address, pub); err != nil {
		return err
	}
	e.PublicKeyHex = pub
	return nil
}

// isKeyOfAddress: khoá suy ra đúng địa chỉ (tài khoản thường, không hỏi chuỗi), hoặc là khoá hiện
// hành của địa chỉ theo chuỗi (tài khoản đã đổi khoá).
func (a *API) isKeyOfAddress(ctx context.Context, address, pub string) (bool, error) {
	derived := auth.DeriveAddress(pub)
	if derived == address {
		return true, nil
	}
	cur, err := a.Chain.GetCurrentKey(ctx, address)
	if err != nil || cur == nil {
		return false, err
	}
	return derived == strings.ToLower(cur.AuthKey), nil
}

// rotatedKey: khoá trong chỉ mục không suy ra địa chỉ, tức là tài khoản đã đổi khoá.
func rotatedKey(e *db.Entity) bool {
	return e != nil && auth.DeriveAddress(e.PublicKeyHex) != strings.ToLower(e.Address)
}

// issuerKeysAt trả các khoá được tính là của đơn vị cấp lúc neo. Chưa đổi khoá, hoặc đổi ngoài hệ
// thống nên chuỗi không có lịch sử: khoá trong chỉ mục. Có lịch sử: khoá phủ thời điểm neo, hai đầu
// đều tính vì giao dịch neo và giao dịch đổi khoá có thể cùng một giây. Cùng các nhánh với
// key_history::check_key_at; `current`: xem issuerKeyHistory.
func issuerKeysAt(e *db.Entity, history []chain.KeyPeriod, current string, anchoredAt int64) []string {
	if e == nil {
		return nil
	}
	if len(history) == 0 {
		return []string{e.PublicKeyHex}
	}
	var keys []string
	add := func(pub string) {
		if !slices.ContainsFunc(keys, func(k string) bool { return strings.EqualFold(k, pub) }) {
			keys = append(keys, pub)
		}
	}
	for _, p := range history {
		if anchoredAt >= p.From && (p.To == 0 || anchoredAt <= p.To) {
			add(p.PublicKey)
		}
		// Khoá gốc đã dùng từ đầu, kể cả khi lần đổi đầu tiên diễn ra ngoài hệ thống nên mốc đầu tiên là của khoá khác.
		if anchoredAt <= history[0].To && auth.DeriveAddress(p.PublicKey) == strings.ToLower(e.Address) {
			add(p.PublicKey)
		}
	}
	// Khoá đang dùng trên chuỗi mà lịch sử chưa biết.
	if anchoredAt >= history[len(history)-1].From && current != "" && auth.DeriveAddress(e.PublicKeyHex) == current {
		add(e.PublicKeyHex)
	}
	return keys
}

// issuerKeyHistory đọc lịch sử khoá của đơn vị đã đổi khoá, và khoá xác thực hiện hành (`current`) khi khoá trong
// chỉ mục chưa có trong lịch sử đó (đổi thêm ngoài hệ thống); bình thường chỉ một lời gọi.
func (a *API) issuerKeyHistory(ctx context.Context, e *db.Entity) (history []chain.KeyPeriod, current string, err error) {
	if history, err = a.Chain.GetKeyHistory(ctx, e.Address); err != nil || len(history) == 0 {
		return history, "", err
	}
	for _, p := range history {
		if strings.EqualFold(p.PublicKey, e.PublicKeyHex) {
			return history, "", nil
		}
	}
	cur, err := a.Chain.GetCurrentKey(ctx, e.Address)
	if err != nil || cur == nil {
		return history, "", err
	}
	return history, strings.ToLower(cur.AuthKey), nil
}

// holderKeyProblem: chữ ký trình bày là chữ ký "bây giờ" nên khoá trong chỉ mục phải còn là khoá hiện
// hành trên chuỗi (chủ ví có thể đã đổi mà chưa đăng nhập lại). Chế độ không nối chuỗi thì bỏ qua.
func (a *API) holderKeyProblem(ctx context.Context, e *db.Entity) string {
	if a.Chain.Offline() {
		return ""
	}
	id, err := a.Chain.GetIdentity(ctx, e.Address)
	if err != nil || len(id.AuthKey) != 66 {
		return "Không đọc được khoá hiện hành của người trình bày trên chuỗi lúc này"
	}
	if auth.DeriveAddress(e.PublicKeyHex) != strings.ToLower(id.AuthKey) {
		return "Người trình bày đã đổi khoá, cần tạo lại bản trình bày"
	}
	return ""
}
