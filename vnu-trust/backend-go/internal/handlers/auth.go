package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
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

func (a *API) AuthMe(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	e, err := a.Store.RequireEntity(r.Context(), c.Address)
	if err != nil {
		return err
	}
	ctx := r.Context()
	a.resolveRole(ctx, e) // S2: vai trò theo chuỗi, trước khi tính consistent
	// P5: bốn câu hỏi độc lập — chạy song song (trước đây tuần tự, 4 vòng fullnode).
	// Một câu lỗi (fullnode không đọc được) ⇒ cả yêu cầu 502, không coi là false.
	var hasDID, isAdmin, isIssuer, canDelegate bool
	var errs [4]error
	var wg sync.WaitGroup
	for _, f := range []func(){
		func() { hasDID, errs[0] = a.Chain.HasActiveDID(ctx, e.Address) },
		func() { isAdmin, errs[1] = a.Chain.IsActiveAdmin(ctx, e.Address) },
		func() { isIssuer, errs[2] = a.Chain.IsActiveIssuer(ctx, e.Address) },
		func() { canDelegate, errs[3] = a.Chain.CanDelegate(ctx, e.Address) },
	} {
		wg.Add(1)
		go func(f func()) { defer wg.Done(); f() }(f)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return e
		}
	}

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
			"canDelegate": canDelegate,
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
