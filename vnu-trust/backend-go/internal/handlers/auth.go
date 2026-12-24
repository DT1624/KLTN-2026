package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

const challengeTTL = 5 * 60 * 1e9 // 5 phút

func (a *API) AuthChallenge(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Address string `json:"address"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	address, err := httpx.Address(body.Address, "address")
	if err != nil {
		return err
	}

	// Xô theo (IP, địa chỉ ví): kiểm trong bộ nhớ, trước khi chạm CSDL. Kèm IP vì địa chỉ ví công khai,
	// khoá chỉ theo địa chỉ thì người ngoài chặn được đăng nhập của ví khác.
	if rl := a.challengeLimit; rl != nil && !rl.AllowKey(a.ipKey(r)+"|"+address) {
		return httpx.TooMany(rl.RetryAfter(), "Quá nhiều yêu cầu, thử lại sau")
	}

	// Chỉ phát challenge cho địa chỉ đã đăng ký, tránh để kẻ lạ dò địa chỉ.
	e, err := a.Store.EntityByAddress(r.Context(), address)
	if err != nil {
		return err
	}
	if e == nil {
		return httpx.Unauthorized("Tài khoản chưa đăng ký trong hệ thống")
	}

	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	nonce := uuid.NewString() + "." + hex.EncodeToString(buf)

	expires, err := a.Store.CreateChallenge(r.Context(), address, nonce, challengeTTL)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{
		"nonce":     nonce,
		"message":   auth.ChallengeMessage(address, nonce),
		"expiresAt": expires.UTC(),
	})
	return nil
}

func (a *API) AuthVerify(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Address   string `json:"address"`
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
		// Khoá ví đang dùng; bỏ trống = khoá đã ghi danh. Cần khi ví vừa đổi khoá.
		PublicKeyHex string `json:"publicKeyHex"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	address, err := httpx.Address(body.Address, "address")
	if err != nil {
		return err
	}
	signature, err := httpx.Signature(body.Signature, "signature")
	if err != nil {
		return err
	}
	if len(body.Nonce) < 8 {
		return httpx.BadRequest("nonce: không hợp lệ")
	}

	pub := ""
	if body.PublicKeyHex != "" {
		if pub, err = httpx.PublicKey(body.PublicKeyHex, "publicKeyHex"); err != nil {
			return err
		}
	}

	// Lấy và đánh dấu đã dùng trong CÙNG một câu lệnh — hai yêu cầu song song
	// không thể cùng dùng một nonce.
	challengeAddr, err := a.Store.ConsumeChallenge(r.Context(), body.Nonce)
	if err != nil {
		return err
	}
	if challengeAddr != address {
		return httpx.Unauthorized("Challenge không thuộc về địa chỉ này")
	}

	e, err := a.Store.EntityByAddress(r.Context(), address)
	if err != nil {
		return err
	}
	if e == nil {
		return httpx.Unauthorized("Tài khoản chưa đăng ký trong hệ thống")
	}

	if pub == "" {
		pub = e.PublicKeyHex
	}
	if !auth.VerifySignature(pub, auth.ChallengeMessage(address, body.Nonce), signature) {
		return httpx.Unauthorized("Chữ ký không hợp lệ")
	}
	if err := a.confirmLoginKey(r.Context(), e, pub); err != nil {
		return err
	}

	// S2: vai trò hiệu lực theo chuỗi (ghi đệm CSDL nếu khác); JWT và entity mang vai trò mới.
	a.resolveRole(r.Context(), e)

	token, err := auth.Sign(a.Cfg.JWTSecret, a.Cfg.JWTExpiry, e.Address, e.DID, e.Role, e.PublicKeyHex)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, map[string]any{
		"token": token,
		"entity": map[string]any{
			"address": e.Address, "did": e.DID, "role": e.Role, "label": e.Label,
		},
	})
	return nil
}

// EntityByAddressPublic — hồ sơ công khai của một địa chỉ (không lộ email),
// dùng khi khôi phục ví bằng cụm từ ghi nhớ trên máy khác.
func (a *API) EntityByAddressPublic(w http.ResponseWriter, r *http.Request) error {
	address, err := httpx.Address(r.PathValue("address"), "address")
	if err != nil {
		return err
	}
	e, err := a.Store.EntityByAddress(r.Context(), address)
	if err != nil {
		return err
	}
	if e == nil {
		return httpx.NotFound("Không tìm thấy thực thể")
	}
	// Không lộ email và tên hiển thị (thường là họ tên thật) ra tuyến công khai —
	// ghép với sự kiện VCIssuedEvent công khai là biết "ai có bằng gì" (P-05).
	httpx.OK(w, http.StatusOK, struct {
		*db.Entity
		Label *string `json:"label"`
		Email *string `json:"email"`
	}{Entity: e})
	return nil
}

// maxEntityLookup là số địa chỉ tối đa của một yêu cầu tra gộp (bằng một phần tải phong bì).
const maxEntityLookup = 128

// entityPublicItem là một mục của tra gộp: cùng khoá JSON với GET /entities/by-address/{address}; địa chỉ
// không có thì mọi trường khác là null (không 404 cả lô). label và email luôn null như tuyến đơn (P-05).
type entityPublicItem struct {
	ID           *string    `json:"id"`
	Address      string     `json:"address"`
	PublicKeyHex *string    `json:"public_key_hex"`
	DID          *string    `json:"did"`
	Role         *string    `json:"role"`
	Label        *string    `json:"label"`
	Email        *string    `json:"email"`
	CreatedAt    *time.Time `json:"created_at"`
	UpdatedAt    *time.Time `json:"updated_at"`
}

// EntitiesByAddressPublic — tra gộp hồ sơ công khai (không đăng nhập, như tuyến đơn) để giao diện lấy khoá
// danh bạ của cả lô người nhận bằng một yêu cầu. Thân {addresses: [1..128]}; địa chỉ chuẩn hoá, trùng bỏ
// (giữ thứ tự xuất hiện đầu tiên); MỘT truy vấn CSDL.
func (a *API) EntitiesByAddressPublic(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Addresses []string `json:"addresses"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if len(body.Addresses) < 1 || len(body.Addresses) > maxEntityLookup {
		return httpx.BadRequest("addresses: cần 1..%d địa chỉ", maxEntityLookup)
	}
	addrs := make([]string, 0, len(body.Addresses))
	seen := make(map[string]bool, len(body.Addresses))
	for i, raw := range body.Addresses {
		addr, err := httpx.Address(raw, fmt.Sprintf("addresses[%d]", i))
		if err != nil {
			return err
		}
		if !seen[addr] {
			seen[addr] = true
			addrs = append(addrs, addr)
		}
	}
	found, err := a.Store.EntitiesByAddresses(r.Context(), addrs)
	if err != nil {
		return err
	}
	items := make([]entityPublicItem, len(addrs))
	for i, addr := range addrs {
		items[i].Address = addr
		if e := found[addr]; e != nil {
			items[i] = entityPublicItem{ID: &e.ID, Address: addr, PublicKeyHex: &e.PublicKeyHex, DID: &e.DID,
				Role: &e.Role, CreatedAt: &e.CreatedAt, UpdatedAt: &e.UpdatedAt}
		}
	}
	httpx.OK(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (a *API) AuthMe(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	e, err := a.Store.RequireEntity(r.Context(), c.Address)
	if err != nil {
		return err
	}
	ctx := r.Context()
	a.resolveRole(ctx, e) // S2: vai trò theo chuỗi, trước khi tính consistent
	// Một lời gọi get_identity (đệm 5 s, cùng đệm với resolveRole) thay bốn view lẻ.
	// Không đọc được (fullnode lỗi) ⇒ cả yêu cầu 502, không coi là false.
	id, err := a.Chain.GetIdentity(ctx, e.Address)
	if err != nil {
		return err
	}
	hasDID, isAdmin, isIssuer := id.DIDActive, id.AdminActive, id.IssuerActive

	consistent := hasDID
	switch e.Role {
	case "issuer":
		consistent = isIssuer
	case "admin":
		consistent = isAdmin
	}

	httpx.OK(w, http.StatusOK, map[string]any{
		"entity": e,
		"onChain": map[string]any{
			"hasActiveDid": hasDID, "isActiveAdmin": isAdmin, "isActiveIssuer": isIssuer,
			// Được phép cấp quyền cho issuer khác (root, admin, hoặc issuer có bit uỷ quyền — F-02).
			"canDelegate": id.CanDelegate,
			// Địa chỉ chính là root (ví đơn). Thành viên hội đồng xem ở GET /api/authority/root (isOwner).
			"isRoot": id.IsRoot,
			// Trạng thái vai trò theo tên: "" = chưa từng có; active | suspended | revoked.
			"adminStatus": id.AdminStatus, "issuerStatus": id.IssuerStatus,
		},
		"consistent": consistent,
	})
	return nil
}

func (a *API) RegisterEntity(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Address      string  `json:"address"`
		PublicKeyHex string  `json:"publicKeyHex"`
		DID          string  `json:"did"`
		Label        string  `json:"label"`
		Email        *string `json:"email"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}

	address, err := httpx.Address(body.Address, "address")
	if err != nil {
		return err
	}
	pub, err := httpx.PublicKey(body.PublicKeyHex, "publicKeyHex")
	if err != nil {
		return err
	}
	did, err := httpx.DID(body.DID, "did")
	if err != nil {
		return err
	}
	label := strings.TrimSpace(body.Label)
	if n := utf8.RuneCountInString(label); n < 2 || n > 120 {
		return httpx.BadRequest("label: tên hiển thị phải dài 2..120 ký tự")
	}
	if body.Email != nil && !httpx.ValidEmail(*body.Email) {
		return httpx.BadRequest("email: email không hợp lệ")
	}

	// Địa chỉ phải là địa chỉ của CHÍNH khoá công khai được khai (S-01). Thiếu
	// bước này thì ai cũng ghi danh được địa chỉ của người khác — kể cả admin hay
	// root trên chuỗi chưa ghi danh — bằng khoá của mình, rồi ký challenge mà đăng nhập.
	// Tài khoản đã đổi khoá thì khoá không còn suy ra địa chỉ: hỏi chuỗi, và chỉ khi đó mới hỏi.
	if ok, err := a.isKeyOfAddress(r.Context(), address, pub); err != nil {
		return err
	} else if !ok {
		return httpx.BadRequest("Địa chỉ ví không khớp khoá công khai (địa chỉ = SHA3-256(khoá công khai ‖ 0x00))")
	}

	// DID phải đúng bằng <DID_METHOD>:<địa chỉ> để không thể mạo danh DID của người khác (S1).
	if did != a.Cfg.DIDMethod+":"+address {
		return httpx.BadRequest("DID phải đúng dạng %s:<địa chỉ ví>", a.Cfg.DIDMethod)
	}

	if e, err := a.Store.EntityByAddress(r.Context(), address); err != nil {
		return err
	} else if e != nil {
		return httpx.Conflict("Địa chỉ ví này đã được đăng ký")
	}
	if e, err := a.Store.EntityByDID(r.Context(), did); err != nil {
		return err
	} else if e != nil {
		return httpx.Conflict("DID này đã được đăng ký")
	}

	// Địa chỉ đã có DID hoạt động trên chuỗi thì khoá ghi danh phải là khoá HIỆN HÀNH (auth_key): chủ ví đã đổi
	// khoá thì khoá cũ (kể cả của kẻ lấy được nó) không được ghi danh lại làm khoá của chỉ mục. Đọc sau các
	// kiểm tra CSDL rẻ; không đọc được chuỗi ⇒ 502, không coi là hợp lệ.
	if !a.Chain.Offline() {
		id, err := a.Chain.GetIdentity(r.Context(), address)
		if err != nil {
			return err
		}
		if id.HasDID && id.DIDActive {
			if len(id.AuthKey) != 66 {
				return httpx.Upstream("Không đọc được khoá của tài khoản trên chuỗi, thử lại sau")
			}
			if auth.DeriveAddress(pub) != strings.ToLower(id.AuthKey) {
				return httpx.BadRequest("Khoá công khai không phải khoá hiện hành của địa chỉ này trên chuỗi: hãy đăng ký bằng khoá mới")
			}
		}
	}

	// Vai trò luôn là holder; vai trò thật do chuỗi quyết định lúc đăng nhập (resolveRole).
	e, err := a.Store.RegisterEntity(r.Context(), services.RegisterEntityInput{
		Address: address, PublicKeyHex: pub, DID: did, Role: "holder", Label: label, Email: body.Email,
	})
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusCreated, e)
	return nil
}
