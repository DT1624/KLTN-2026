package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Tài liệu BitstringStatusListCredential do ĐƠN VỊ CẤP ký trong trình duyệt. Dịch vụ không giữ
// khoá nên không tự ký: chỉ nhận khi chữ ký đúng khoá đơn vị, còn hạn và dải bit khớp chuỗi; khi
// phục vụ thì kiểm lại y hệt, lệch chuỗi là rơi về bản không ký. So trên dải bit đã giải nén vì
// GZIP của trình duyệt và của Go cho byte khác nhau.

const (
	// statusListTTL: mili giây, bằng thời gian đệm của GET /status. Khớp LIST_TTL_MS của statusListDoc.ts.
	statusListTTL = 5000
	// maxSignedValidity: hạn tối đa của một bản ký.
	maxSignedValidity = 30 * 24 * time.Hour
	// signedClockSkew: cho phép đồng hồ trình duyệt chạy nhanh hơn máy chủ.
	signedClockSkew = 5 * time.Minute
	// maxEncodedList: 16384 byte không nén được vẫn chỉ khoảng 22.000 ký tự base64url.
	maxEncodedList = 24576
)

// signedStatusDoc là hình dạng DUY NHẤT được nhận. DecodeJSON từ chối trường lạ ở mọi cấp; chữ ký
// được kiểm trên chính giá trị đọc vào cấu trúc này, nên thứ được lưu và phát lại đúng là thứ đã ký.
type signedStatusDoc struct {
	Context    []string            `json:"@context"`
	ID         string              `json:"id"`
	Type       []string            `json:"type"`
	Issuer     string              `json:"issuer"`
	ValidFrom  string              `json:"validFrom"`
	ValidUntil string              `json:"validUntil"`
	Subject    signedStatusSubject `json:"credentialSubject"`
	Proof      signedStatusProof   `json:"proof"`
}

type signedStatusSubject struct {
	ID            string `json:"id"`
	Type          string `json:"type"`
	StatusPurpose string `json:"statusPurpose"`
	EncodedList   string `json:"encodedList"`
	TTL           int64  `json:"ttl"`
}

type signedStatusProof struct {
	Type               string `json:"type"`
	Cryptosuite        string `json:"cryptosuite"`
	Created            string `json:"created"`
	VerificationMethod string `json:"verificationMethod"`
	ProofPurpose       string `json:"proofPurpose"`
	ProofValue         string `json:"proofValue"`
}

// signedStatus là bản ký đã kiểm xong; bits nil = bản lưu không còn hợp lệ (vd. đơn vị đã đổi khoá).
type signedStatus struct {
	doc                   signedStatusDoc
	validFrom, validUntil time.Time
	bits                  []byte
}

// state so bản ký với dải bit hiện tại trên chuỗi: none | stale | expired | current.
func (s *signedStatus) state(chainBits []byte, now time.Time) string {
	switch {
	case s == nil:
		return "none"
	case len(chainBits) == 0 || !bytes.Equal(s.bits, chainBits):
		return "stale"
	case !now.Before(s.validUntil):
		return "expired"
	}
	return "current"
}

// servable: bản ký phát được ngay lúc này. Lúc nhận cho đồng hồ trình duyệt nhanh tới signedClockSkew, nên bản ký có thể
// chưa tới validFrom; phát sớm thì bên đọc theo chuẩn sẽ từ chối.
func (s *signedStatus) servable(chainBits []byte, now time.Time) bool {
	return s.state(chainBits, now) == "current" && !now.Before(s.validFrom)
}

// reStatusURL: URL tuyệt đối không có truy vấn/mảnh; phần đuôi /status/<địa chỉ>/<mục đích> kiểm riêng.
var reStatusURL = regexp.MustCompile(`^https?://[^\s?#]{1,400}$`)

// checkSignedStatus kiểm mọi thứ KHÔNG cần chuỗi, rẻ trước: hình dạng, định danh, hạn, chữ ký, rồi
// mới giải nén (chỉ giải nén dữ liệu đã đúng chữ ký đơn vị). Không xét "đã hết hạn" ở đây.
func checkSignedStatus(doc signedStatusDoc, ent *db.Entity) (*signedStatus, error) {
	s := doc.Subject
	if s.StatusPurpose != "revocation" && s.StatusPurpose != "suspension" {
		return nil, httpx.BadRequest("credentialSubject.statusPurpose phải là \"revocation\" hoặc \"suspension\"")
	}
	if !slices.Equal(doc.Context, []string{"https://www.w3.org/ns/credentials/v2"}) {
		return nil, httpx.BadRequest("@context phải là đúng [\"https://www.w3.org/ns/credentials/v2\"]")
	}
	if !slices.Equal(doc.Type, []string{"VerifiableCredential", "BitstringStatusListCredential"}) || s.Type != "BitstringStatusList" {
		return nil, httpx.BadRequest("type của tài liệu không phải danh sách trạng thái dạng bit")
	}
	if doc.Issuer != ent.DID {
		return nil, httpx.BadRequest("issuer phải là DID của đơn vị đang đăng nhập")
	}
	if !reStatusURL.MatchString(doc.ID) || !strings.HasSuffix(doc.ID, "/status/"+ent.Address+"/"+s.StatusPurpose) || s.ID != doc.ID+"#list" {
		return nil, httpx.BadRequest("id không trỏ tới danh sách trạng thái của đơn vị này")
	}
	if s.TTL != statusListTTL {
		return nil, httpx.BadRequest("credentialSubject.ttl phải là %d", statusListTTL)
	}
	from, okFrom := httpx.Datetime(doc.ValidFrom)
	until, okUntil := httpx.Datetime(doc.ValidUntil)
	if !okFrom || !okUntil {
		return nil, httpx.BadRequest("validFrom, validUntil phải là thời điểm ISO 8601 kết thúc bằng Z")
	}
	if !until.After(from) || until.Sub(from) > maxSignedValidity {
		return nil, httpx.BadRequest("Hạn của tài liệu phải sau thời điểm ký và không quá 30 ngày")
	}
	if len(s.EncodedList) > maxEncodedList {
		return nil, httpx.BadRequest("credentialSubject.encodedList dài quá %d ký tự", maxEncodedList)
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(strings.TrimPrefix(ent.PublicKeyHex, "0x"))
	if err != nil {
		return nil, err
	}
	if err := dataintegrity.Verify(m, pub, "assertionMethod", ent.DID); err != nil {
		return nil, httpx.BadRequest("Chữ ký của tài liệu không hợp lệ: %v", err)
	}
	bits, err := inflateStatusList(s.EncodedList)
	if err != nil {
		return nil, err
	}
	return &signedStatus{doc: doc, validFrom: from, validUntil: until, bits: bits}, nil
}

// inflateStatusList giải encodedList, chỉ nhận đúng StatusListBytes byte. Đọc tối đa một byte quá
// ngưỡng nên luồng nén phình to bị dừng ngay.
func inflateStatusList(encoded string) ([]byte, error) {
	body, ok := strings.CutPrefix(encoded, "u")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if !ok || err != nil {
		return nil, httpx.BadRequest("credentialSubject.encodedList phải là \"u\" + base64url không đệm")
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, httpx.BadRequest("credentialSubject.encodedList không phải dữ liệu GZIP")
	}
	bits, err := io.ReadAll(io.LimitReader(zr, chain.StatusListBytes+1))
	if err != nil || len(bits) != chain.StatusListBytes {
		return nil, httpx.BadRequest("Dải bit phải giải nén ra đúng %d byte", chain.StatusListBytes)
	}
	return bits, nil
}

// storedSignedStatus đọc bản ký đã lưu và kiểm lại bằng khoá HIỆN TẠI của đơn vị. nil = chưa có.
func (a *API) storedSignedStatus(ctx context.Context, ent *db.Entity, purpose string) (*signedStatus, error) {
	raw, err := a.Store.SignedStatusList(ctx, ent.Address, purpose)
	if err != nil || raw == nil {
		return nil, err
	}
	var doc signedStatusDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	s, err := checkSignedStatus(doc, ent)
	if err != nil || doc.Subject.StatusPurpose != purpose {
		return &signedStatus{}, nil
	}
	return s, nil
}

// servableSignedStatus là bản ký dùng được cho GET /status ứng với dải bit vừa đọc từ chuỗi, nil =
// dùng bản không ký. Lỗi CSDL không được làm hỏng tuyến công khai: rơi về bản không ký.
func (a *API) servableSignedStatus(ctx context.Context, ent *db.Entity, purpose string, chainBits []byte) *signedStatus {
	if ent == nil {
		return nil
	}
	s, err := a.storedSignedStatus(ctx, ent, purpose)
	if err != nil {
		slog.Warn("không đọc được bản ký của danh sách trạng thái", "err", err)
		return nil
	}
	if !s.servable(chainBits, time.Now()) {
		return nil
	}
	return s
}

func chainPurpose(name string) int {
	if name == "suspension" {
		return chain.PurposeSuspend
	}
	return chain.PurposeRevoke
}

func signedStatusView(purpose, state string, s *signedStatus) map[string]any {
	v := map[string]any{"purpose": purpose, "state": state, "validFrom": nil, "validUntil": nil}
	if s != nil && s.bits != nil {
		v["validFrom"], v["validUntil"] = isoMillis(s.validFrom), isoMillis(s.validUntil)
	}
	return v
}

// PublishSignedStatus nhận bản ký của chính đơn vị đang đăng nhập. Thứ tự: hình dạng, định danh,
// hạn, chữ ký, giải nén (không chạm chuỗi) → quyền cấp bằng trên chuỗi → so dải bit với chuỗi.
func (a *API) PublishSignedStatus(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Document signedStatusDoc `json:"document"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	ctx := r.Context()
	ent, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	s, err := checkSignedStatus(body.Document, ent)
	if err != nil {
		return err
	}
	now := time.Now()
	if s.validFrom.After(now.Add(signedClockSkew)) {
		return httpx.BadRequest("Thời điểm ký ở tương lai, hãy kiểm tra đồng hồ của máy")
	}
	if !now.Before(s.validUntil) {
		return httpx.BadRequest("Tài liệu đã hết hạn")
	}

	active, err := a.Chain.IsActiveIssuer(ctx, ent.Address)
	if err != nil {
		return err
	}
	if !active {
		return httpx.Forbidden("Địa chỉ này chưa được cấp quyền issuer trên chuỗi hoặc quyền đã hết hiệu lực")
	}
	purpose := s.doc.Subject.StatusPurpose
	bits := a.Chain.GetStatusList(ctx, ent.Address, chainPurpose(purpose))
	if bits == nil {
		return httpx.Upstream("Không đọc được danh sách trạng thái trên chuỗi")
	}
	if !bytes.Equal(bits, s.bits) {
		return httpx.Conflict("Dải bit trong tài liệu không khớp trạng thái hiện tại trên chuỗi, hãy ký lại")
	}
	raw, err := json.Marshal(s.doc)
	if err != nil {
		return err
	}
	if err := a.Store.SaveSignedStatusList(ctx, ent.Address, purpose, raw); err != nil {
		return err
	}
	a.statusCache().Invalidate(ent.Address + "|" + purpose)
	httpx.OK(w, http.StatusCreated, signedStatusView(purpose, "current", s))
	return nil
}

// SignedStatusState cho đơn vị cấp biết bản ký của mình ở cả hai mục đích còn khớp chuỗi không. Đọc
// thẳng chuỗi (không qua đệm) để ngay sau khi thu hồi đã báo lỗi thời; chưa có bản ký thì không hỏi chuỗi.
func (a *API) SignedStatusState(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	ent, err := a.Store.RequireEntity(ctx, middleware.ClaimsFrom(ctx).Address)
	if err != nil {
		return err
	}
	items := make([]map[string]any, 0, 2)
	for _, purpose := range []string{"revocation", "suspension"} {
		s, err := a.storedSignedStatus(ctx, ent, purpose)
		if err != nil {
			return err
		}
		var bits []byte
		if s != nil {
			if bits = a.Chain.GetStatusList(ctx, ent.Address, chainPurpose(purpose)); bits == nil {
				return httpx.Upstream("Không đọc được danh sách trạng thái trên chuỗi")
			}
		}
		items = append(items, signedStatusView(purpose, s.state(bits, time.Now()), s))
	}
	httpx.OK(w, http.StatusOK, map[string]any{"items": items})
	return nil
}
