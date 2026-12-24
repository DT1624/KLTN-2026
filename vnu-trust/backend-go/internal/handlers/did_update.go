package handlers

import (
	"bytes"
	"encoding/hex"
	"math"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Kích thước tối đa của tài liệu DID (bản tuần tự hoá tất định).
const maxDIDDocBytes = 256 * 1024

// version trong CSDL là INTEGER: chặn trước để expected+1 không tràn.
const maxExpectedVersion = math.MaxInt32 - 1

var (
	// Khoá cấp cao nhất được phép trong tài liệu DID sau cập nhật.
	didDocAllowedKeys = map[string]bool{
		"@context": true, "id": true, "controller": true, "verificationMethod": true,
		"authentication": true, "assertionMethod": true, "created": true, "updated": true,
		"vnu:profile": true,
	}
	didProfileAllowedKeys = map[string]bool{
		"name": true, "code": true, "role": true, "grantedBy": true, "grantedByRole": true,
		"grantedAt": true, "roleVersion": true, "approvalCid": true,
	}
	didVMAllowedKeys = map[string]bool{
		"id": true, "type": true, "controller": true, "publicKeyHex": true, "publicKeyMultibase": true,
	}
	reLowerAddr = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
)

const (
	vmTypeEd2020    = "Ed25519VerificationKey2020"
	vmTypeMultikey  = "Multikey"
	contextDID      = "https://www.w3.org/ns/did/v1"
	contextMultikey = "https://w3id.org/security/multikey/v1"
)

// contextOK: phần tử đầu phải là ngữ cảnh DID; verificationMethod dùng Multikey thì
// @context phải khai báo multikey/v1.
func contextOK(ctxArr []any, vms any) (string, bool) {
	if first, _ := ctxArr[0].(string); first != contextDID {
		return "docJson.@context: phần tử đầu phải là " + contextDID, false
	}
	list, _ := vms.([]any)
	for _, v := range list {
		if m, ok := v.(map[string]any); ok && m["type"] == vmTypeMultikey {
			for _, c := range ctxArr {
				if s, _ := c.(string); s == contextMultikey {
					return "", true
				}
			}
			return "docJson.@context: verificationMethod dùng Multikey thì phải có " + contextMultikey, false
		}
	}
	return "", true
}

// vmKeyBytes lấy 32 byte khoá Ed25519 từ một verificationMethod: đúng MỘT trong
// publicKeyHex (hex 32 byte) hoặc publicKeyMultibase ('z' + base58btc, tiền tố
// multicodec ed25519-pub 0xed 0x01). Cho phép đổi cách ghi, không cho đổi khoá.
func vmKeyBytes(m map[string]any) ([]byte, bool) {
	h, hasHex := m["publicKeyHex"].(string)
	mb, hasMb := m["publicKeyMultibase"].(string)
	if hasHex == hasMb {
		return nil, false
	}
	if hasHex {
		raw, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(h), "0x"))
		if err != nil || len(raw) != 32 {
			return nil, false
		}
		return raw, true
	}
	// Khoá Ed25519 multikey dài 48 ký tự; chặn độ dài trước khi giải base58 (O(n^2)).
	if !strings.HasPrefix(mb, "z") || len(mb) > 60 {
		return nil, false
	}
	raw, ok := dataintegrity.Base58Decode(mb[1:])
	if !ok || len(raw) != 34 || raw[0] != 0xed || raw[1] != 0x01 {
		return nil, false
	}
	return raw[2:], true
}

// validateNewDIDDoc: kiểm NGHIÊM tài liệu DID đăng ký lần đầu, cùng tập quy tắc với cập nhật
// (khoá cấp cao, @context, vnu:profile, verificationMethod chỉ gồm khoá cho phép) và ràng
// khoá đầu tiên vào khoá công khai của tài khoản đang đăng nhập — để không ai đăng ký tài
// liệu chứa khoá của người khác. Chỉ so sánh trong bộ nhớ, đặt trước giao dịch.
func validateNewDIDDoc(doc map[string]any, did, pubKeyHex string) error {
	if id, _ := doc["id"].(string); id != did {
		return httpx.BadRequest("docJson.id phải bằng did")
	}
	ctxArr, ok := doc["@context"].([]any)
	if !ok || len(ctxArr) == 0 {
		return httpx.BadRequest("docJson.@context: bắt buộc, phải là mảng")
	}
	if msg, ok := contextOK(ctxArr, doc["verificationMethod"]); !ok {
		return httpx.BadRequest("%s", msg)
	}
	for k, v := range doc {
		if !didDocAllowedKeys[k] {
			return httpx.BadRequest("docJson: khoá %q không được phép", k)
		}
		if k == "controller" || k == "created" || k == "updated" {
			if s, ok := v.(string); !ok || (k == "controller" && s != did) {
				return httpx.BadRequest("docJson.%s: không hợp lệ", k)
			}
		}
	}
	vms, _ := doc["verificationMethod"].([]any)
	if len(vms) == 0 {
		return httpx.BadRequest("docJson.verificationMethod: bắt buộc, phải là mảng không rỗng")
	}
	if len(vms) != 1 {
		return httpx.BadRequest("docJson.verificationMethod: đăng ký lần đầu chỉ gồm đúng một khoá")
	}
	keyID := did + "#key-1"
	for _, k := range []string{"authentication", "assertionMethod"} {
		if !reflect.DeepEqual(doc[k], []any{keyID}) {
			return httpx.BadRequest("docJson.%s: phải đúng [%q]", k, keyID)
		}
	}
	var first []byte
	for i, v := range vms {
		m, ok := v.(map[string]any)
		if !ok {
			return httpx.BadRequest("docJson.verificationMethod: phần tử phải là đối tượng")
		}
		for k := range m {
			if !didVMAllowedKeys[k] {
				return httpx.BadRequest("docJson.verificationMethod: khoá %q không được phép", k)
			}
		}
		if m["id"] != keyID || m["controller"] != did {
			return httpx.BadRequest("docJson.verificationMethod: id phải là %s và controller phải là did", keyID)
		}
		if t := m["type"]; t != vmTypeEd2020 && t != vmTypeMultikey {
			return httpx.BadRequest("docJson.verificationMethod: type phải là %s hoặc %s", vmTypeEd2020, vmTypeMultikey)
		}
		if m["type"] == vmTypeMultikey {
			if _, has := m["publicKeyHex"]; has {
				return httpx.BadRequest("docJson.verificationMethod: Multikey chỉ nhận publicKeyMultibase")
			}
		}
		kb, ok := vmKeyBytes(m)
		if !ok {
			return httpx.BadRequest("docJson.verificationMethod: khoá công khai không đọc được (cần đúng một trong publicKeyHex, publicKeyMultibase)")
		}
		if i == 0 {
			first = kb
		}
	}
	if want, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(pubKeyHex), "0x")); err != nil || !bytes.Equal(first, want) {
		return httpx.BadRequest("docJson.verificationMethod[0]: khoá không khớp khoá công khai của tài khoản đang đăng nhập")
	}
	if v, has := doc["vnu:profile"]; has {
		p, ok := v.(map[string]any)
		if !ok {
			return httpx.BadRequest("docJson.vnu:profile: phải là đối tượng")
		}
		if err := validateDIDProfile(p); err != nil {
			return err
		}
	}
	return nil
}

// sameVerificationMethods: cùng số phần tử, cùng id/type/controller, cùng khoá. Ngoại lệ: khoá của
// #key-1 (phần tử đầu) được thay bằng accountKeyHex, khoá hiện hành của tài khoản (chuỗi đã xác nhận
// lúc đăng nhập), vì ví vừa đổi khoá.
func sameVerificationMethods(old, cur any, accountKeyHex string) bool {
	a, ok1 := old.([]any)
	b, ok2 := cur.([]any)
	if !ok1 || !ok2 || len(a) != len(b) {
		return false
	}
	for i := range a {
		ma, ok1 := a[i].(map[string]any)
		mb, ok2 := b[i].(map[string]any)
		if !ok1 || !ok2 {
			return false
		}
		for k := range mb {
			if !didVMAllowedKeys[k] {
				return false
			}
		}
		for _, k := range []string{"id", "controller"} {
			if !reflect.DeepEqual(ma[k], mb[k]) {
				return false
			}
		}
		// Kiểu giữ nguyên, trừ lối nâng cấp một chiều Ed25519VerificationKey2020 → Multikey
		// (Controlled Identifiers v1.0); khoá được so bằng byte ngay dưới.
		if !reflect.DeepEqual(ma["type"], mb["type"]) &&
			!(ma["type"] == vmTypeEd2020 && mb["type"] == vmTypeMultikey) {
			return false
		}
		// Multikey chỉ chấp nhận publicKeyMultibase.
		if mb["type"] == vmTypeMultikey {
			if _, has := mb["publicKeyHex"]; has {
				return false
			}
			if _, has := mb["publicKeyMultibase"]; !has {
				return false
			}
		}
		ka, okA := vmKeyBytes(ma)
		kb, okB := vmKeyBytes(mb)
		if !okA || !okB {
			return false
		}
		if !bytes.Equal(ka, kb) {
			acct, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(accountKeyHex), "0x"))
			if i != 0 || err != nil || !bytes.Equal(kb, acct) {
				return false
			}
		}
	}
	return true
}

// wholeNumber: số nguyên trong khoảng [min, 2^53) — số JSON giải ra float64.
func wholeNumber(v any, min float64) (float64, bool) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || f < min || f >= 1<<53 {
		return 0, false
	}
	return f, true
}

func validateDIDProfile(p map[string]any) error {
	for k := range p {
		if !didProfileAllowedKeys[k] {
			return httpx.BadRequest("docJson.vnu:profile: khoá %q không được phép", k)
		}
	}
	name, ok := p["name"].(string)
	if n := utf8.RuneCountInString(name); !ok || n < 1 || n > 120 {
		return httpx.BadRequest("docJson.vnu:profile.name: chuỗi 1..120 ký tự")
	}
	if v, has := p["code"]; has {
		if s, ok := v.(string); !ok || utf8.RuneCountInString(s) > 40 {
			return httpx.BadRequest("docJson.vnu:profile.code: chuỗi tối đa 40 ký tự")
		}
	}
	if r, ok := p["role"].(string); !ok || (r != "admin" && r != "issuer") {
		return httpx.BadRequest("docJson.vnu:profile.role: phải là admin hoặc issuer")
	}
	if s, ok := p["grantedBy"].(string); !ok || !reLowerAddr.MatchString(s) {
		return httpx.BadRequest("docJson.vnu:profile.grantedBy: phải là 0x + 64 hex chữ thường")
	}
	if r, ok := p["grantedByRole"].(string); !ok || (r != "root" && r != "admin" && r != "issuer") {
		return httpx.BadRequest("docJson.vnu:profile.grantedByRole: phải là root, admin hoặc issuer")
	}
	if _, ok := wholeNumber(p["grantedAt"], 0); !ok {
		return httpx.BadRequest("docJson.vnu:profile.grantedAt: số nguyên không âm")
	}
	if _, ok := wholeNumber(p["roleVersion"], 1); !ok {
		return httpx.BadRequest("docJson.vnu:profile.roleVersion: số nguyên từ 1")
	}
	if v, has := p["approvalCid"]; has {
		s, _ := v.(string)
		if _, err := httpx.CID(s, "docJson.vnu:profile.approvalCid"); err != nil {
			return err
		}
	}
	return nil
}

// UpdateDID ghi chỉ mục sau khi chủ DID TỰ ký did_registry::update_did_document.
// Cùng thứ tự rẻ → đắt với SaveDID: định dạng, so DID, băm, cấu trúc tài liệu (đều
// không I/O ngoài một lượt CSDL), rồi giao dịch, rồi hỏi lại chuỗi.
func (a *API) UpdateDID(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		DID             string         `json:"did"`
		DocumentCID     string         `json:"documentCid"`
		DocumentHash    string         `json:"documentHash"`
		DocJSON         map[string]any `json:"docJson"`
		TxHash          string         `json:"txHash"`
		ExpectedVersion *int64         `json:"expectedVersion"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	did, err := httpx.DID(body.DID, "did")
	if err != nil {
		return err
	}
	cid, err := httpx.CID(body.DocumentCID, "documentCid")
	if err != nil {
		return err
	}
	hash, err := httpx.Hash32(body.DocumentHash, "documentHash")
	if err != nil {
		return err
	}
	txHash, err := httpx.TxHash(body.TxHash, "txHash")
	if err != nil {
		return err
	}
	if body.ExpectedVersion == nil || *body.ExpectedVersion < 1 || *body.ExpectedVersion > maxExpectedVersion {
		return httpx.BadRequest("expectedVersion: số nguyên từ 1")
	}
	expected := *body.ExpectedVersion
	if body.DocJSON == nil {
		return httpx.BadRequest("docJson: bắt buộc")
	}

	c := middleware.ClaimsFrom(r.Context())
	e, err := a.Store.RequireEntity(r.Context(), c.Address)
	if err != nil {
		return err
	}
	if did != e.DID {
		return httpx.BadRequest("DID không khớp với tài khoản đang đăng nhập")
	}

	// (1) Băm khớp nội dung.
	canon := auth.CanonicalJSON(body.DocJSON)
	if got := auth.SHA3256String(canon); got != hash {
		return httpx.BadRequest("Hash tài liệu không khớp nội dung (tính được %s, khai %s)", got, hash)
	}
	// (2) Cấu trúc tài liệu.
	doc := body.DocJSON
	if id, _ := doc["id"].(string); id != did {
		return httpx.BadRequest("docJson.id phải bằng did")
	}
	if ctxArr, ok := doc["@context"].([]any); !ok || len(ctxArr) == 0 {
		return httpx.BadRequest("docJson.@context: bắt buộc, phải là mảng")
	}
	existing, err := a.Store.DIDByDID(r.Context(), did)
	if err != nil {
		return err
	}
	if existing == nil {
		return httpx.NotFound("Chưa có DID để cập nhật")
	}
	if !sameVerificationMethods(existing.DocJSON["verificationMethod"], doc["verificationMethod"], e.PublicKeyHex) {
		return httpx.BadRequest("docJson.verificationMethod: không được đổi khoá hay nội dung so với bản trước")
	}
	if msg, ok := contextOK(doc["@context"].([]any), doc["verificationMethod"]); !ok {
		return httpx.BadRequest("%s", msg)
	}
	if !reflect.DeepEqual(existing.DocJSON["authentication"], doc["authentication"]) {
		return httpx.BadRequest("docJson.authentication: không được đổi so với bản trước")
	}
	if !reflect.DeepEqual(existing.DocJSON["assertionMethod"], doc["assertionMethod"]) {
		return httpx.BadRequest("docJson.assertionMethod: không được đổi so với bản trước")
	}
	for k, v := range doc {
		if !didDocAllowedKeys[k] {
			return httpx.BadRequest("docJson: khoá %q không được phép", k)
		}
		if k == "controller" || k == "created" || k == "updated" {
			if s, ok := v.(string); !ok || (k == "controller" && s != did) {
				return httpx.BadRequest("docJson.%s: không hợp lệ", k)
			}
		}
	}
	if v, has := doc["vnu:profile"]; has {
		p, ok := v.(map[string]any)
		if !ok {
			return httpx.BadRequest("docJson.vnu:profile: phải là đối tượng")
		}
		if err := validateDIDProfile(p); err != nil {
			return err
		}
	}
	if len(canon) > maxDIDDocBytes {
		return httpx.BadRequest("docJson: vượt quá 256 KiB")
	}
	// Chế độ offline đọc trạng thái và phiên bản từ chính chỉ mục: phải đang active (như đường
	// trực tuyến, 400) và đúng bản đang kỳ vọng (409).
	if a.Chain.Offline() {
		if existing.Status != "active" {
			return httpx.BadRequest("DID trên chuỗi đang ở trạng thái %q", existing.Status)
		}
		if int64(existing.Version) != expected {
			return httpx.Conflict("Phiên bản DID hiện tại là %d, không khớp expectedVersion", existing.Version)
		}
	}

	// (3) Giao dịch phải có thật, do chính chủ gửi, đúng tham số — đắt, để sau.
	if _, err := a.Chain.VerifyTransactionArgs(r.Context(), txHash, a.Chain.EntryUpdateDID(), e.Address,
		[]chain.Arg{chain.ArgBytes(chain.UTF8ToHex(cid)), chain.ArgBytes(hash), chain.ArgU64(expected)}); err != nil {
		return err
	}
	// (4) Hỏi lại chuỗi: chống phát lại giao dịch cũ. Nghiêm ngặt mà không đọc được thì dừng.
	oc, err := a.Chain.ResolveDIDStrict(r.Context(), did)
	if err != nil {
		return err
	}
	if oc == nil {
		return httpx.BadRequest("Không đọc được DID này trên chuỗi — không thể đối chiếu bản cập nhật")
	}
	newVersion := expected + 1
	if !a.Chain.Offline() {
		if oc.Status != "active" {
			return httpx.BadRequest("DID trên chuỗi đang ở trạng thái %q", oc.Status)
		}
		if int64(oc.Version) < expected+1 {
			return httpx.BadRequest("Chuỗi chưa ghi phiên bản mới của DID (phiên bản hiện hành %d)", oc.Version)
		}
		if oc.DocumentCID != cid || strings.ToLower(oc.DocumentHash) != hash {
			return httpx.Conflict("Tài liệu DID đã được cập nhật bởi giao dịch khác")
		}
		newVersion = int64(oc.Version)
	}

	row, err := a.Store.UpdateDID(r.Context(), services.UpdateDIDInput{
		EntityID: e.ID, DID: did, DocumentCID: cid, DocumentHash: hash,
		DocJSON: doc, TxHash: txHash, Version: int(newVersion),
	})
	if err != nil {
		return err
	}
	a.Store.Audit(r.Context(), e.Address, services.AuditDIDUpdate, &did,
		map[string]any{"documentCid": cid, "txHash": txHash, "version": newVersion})
	httpx.OK(w, http.StatusOK, row)
	return nil
}
