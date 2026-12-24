package handlers

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/db"
)

// ---- 5. bindingProblem (verify.go:79-165) ----
// Khoá ed25519 tạo trong test; VC ký bằng auth.CanonicalJSON(vc không có proof) đúng như
// giao diện ký canonicalize(vc). Thứ tự kiểm (verify.go:~101-107): issuer → người nhận →
// credentialStatus → chữ ký → hạn.

const (
	bpIssuerDID = "did:vnu:0x00000000000000000000000000000000000000000000000000000000000000a1"
	bpHolderDID = "did:vnu:0x00000000000000000000000000000000000000000000000000000000000000b1"
)

var bpExpires = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

type bpFixture struct {
	doc    map[string]any
	vc     *db.Credential
	issuer *db.Entity
	holder string
	priv   ed25519.PrivateKey
}

func statusEntry(purpose, idx string) map[string]any {
	return map[string]any{
		"type": "BitstringStatusListEntry", "statusPurpose": purpose, "statusListIndex": idx,
		"statusListCredential": "https://vnu.example/api/status/" + issuerA + "/" + purpose,
	}
}

// newBP dựng VC hợp lệ; mutate chạy TRƯỚC khi ký (chữ ký vẫn hợp lệ ⇒ chỉ đúng trường đã lệch hỏng).
func newBP(t *testing.T, mutate func(doc map[string]any, vc *db.Credential)) *bpFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"@context":          []any{"https://www.w3.org/ns/credentials/v2"},
		"type":              []any{"VerifiableCredential"},
		"issuer":            bpIssuerDID,
		"credentialSubject": map[string]any{"id": bpHolderDID, "degree": "Cu nhan"},
		"credentialStatus":  []any{statusEntry("revocation", "5"), statusEntry("suspension", "5")},
		"validUntil":        "2027-01-01T00:00:00.000Z",
	}
	exp := bpExpires
	vc := &db.Credential{VCID: "vc-binding-1", IssuerDID: bpIssuerDID, IssuerAddress: issuerA, ExpiresAt: &exp}
	if mutate != nil {
		mutate(doc, vc)
	}
	sign := func() string {
		unsigned := map[string]any{}
		for k, v := range doc {
			if k != "proof" {
				unsigned[k] = v
			}
		}
		return hex.EncodeToString(ed25519.Sign(priv, []byte(auth.CanonicalJSON(unsigned))))
	}
	sig := sign()
	// Đường CŨ (chữ ký hex tách rời): type KHÁC DataIntegrityProof. Từ 121 type "DataIntegrityProof" bắt buộc
	// đi nhánh Data Integrity (proofValue 'z…'), nên fixture cũ đổi type; ca Data Integrity ở TestBindingProblem_DataIntegrity.
	doc["proof"] = map[string]any{"type": "Ed25519Signature2020", "proofValue": sig}
	vc.ProofValue = sig
	return &bpFixture{doc: doc, vc: vc, holder: bpHolderDID, priv: priv,
		issuer: &db.Entity{Address: issuerA, PublicKeyHex: hex.EncodeToString(pub)}}
}

func (f *bpFixture) problem() string {
	return bindingProblem(f.doc, f.vc, issuerKeysAt(f.issuer, nil, "", 0), f.holder)
}

func TestBindingProblem_Valid(t *testing.T) {
	if p := newBP(t, nil).problem(); p != "" {
		t.Fatalf("VC hop le bi bao: %q", p)
	}
	// issuer dạng đối tượng {id}.
	f := newBP(t, func(d map[string]any, _ *db.Credential) { d["issuer"] = map[string]any{"id": bpIssuerDID} })
	if p := f.problem(); p != "" {
		t.Fatalf("issuer dang doi tuong: %q", p)
	}
	// validUntil cùng thời điểm, khác cách viết (không mili giây, có offset).
	for _, s := range []string{"2027-01-01T00:00:00Z", "2027-01-01T07:00:00+07:00", "2027-01-01T00:00Z"} {
		f := newBP(t, func(d map[string]any, _ *db.Credential) { d["validUntil"] = s })
		if p := f.problem(); p != "" {
			t.Errorf("validUntil %q cung thoi diem phai hop le: %q", s, p)
		}
	}
	// VC không hạn: không có validUntil và expires_at NULL.
	f = newBP(t, func(d map[string]any, vc *db.Credential) { delete(d, "validUntil"); vc.ExpiresAt = nil })
	if p := f.problem(); p != "" {
		t.Errorf("VC khong han: %q", p)
	}
}

func TestBindingProblem_Mismatches(t *testing.T) {
	cases := []struct {
		name string
		mut  func(d map[string]any, vc *db.Credential)
		post func(f *bpFixture) // chạy sau khi ký
		want string
	}{
		{"issuer khac", func(d map[string]any, _ *db.Credential) {
			d["issuer"] = "did:vnu:0x00000000000000000000000000000000000000000000000000000000000000e1"
		}, nil,
			"issuer trong văn bằng không khớp đơn vị cấp đã ghi"},
		{"issuer doi tuong khong co id", func(d map[string]any, _ *db.Credential) { d["issuer"] = map[string]any{"name": "x"} }, nil,
			"issuer trong văn bằng không khớp đơn vị cấp đã ghi"},
		{"subject.id khac nguoi trinh bay", func(d map[string]any, _ *db.Credential) {
			d["credentialSubject"] = map[string]any{"id": "did:vnu:0x00000000000000000000000000000000000000000000000000000000000000c1"}
		}, nil, "credentialSubject.id không khớp người nhận đã ghi"},
		{"thieu credentialSubject", func(d map[string]any, _ *db.Credential) { delete(d, "credentialSubject") }, nil,
			"credentialSubject.id không khớp người nhận đã ghi"},
		{"subject == issuer (tu cap)", func(d map[string]any, _ *db.Credential) {
			d["credentialSubject"] = map[string]any{"id": bpIssuerDID}
		}, func(f *bpFixture) { f.holder = bpIssuerDID }, "credentialSubject.id trùng đơn vị cấp (tự cấp)"},
		{"thieu muc suspension", func(d map[string]any, _ *db.Credential) {
			d["credentialStatus"] = []any{statusEntry("revocation", "5")}
		}, nil, "thiếu mục credentialStatus suspension"},
		{"thieu muc revocation", func(d map[string]any, _ *db.Credential) {
			d["credentialStatus"] = []any{statusEntry("suspension", "5")}
		}, nil, "thiếu mục credentialStatus revocation"},
		{"khong co credentialStatus", func(d map[string]any, _ *db.Credential) { delete(d, "credentialStatus") }, nil,
			"thiếu mục credentialStatus revocation"},
		{"URL danh sach cua issuer khac", func(d map[string]any, _ *db.Credential) {
			e := statusEntry("revocation", "5")
			e["statusListCredential"] = "https://vnu.example/api/status/0x00000000000000000000000000000000000000000000000000000000000000b2/revocation"
			d["credentialStatus"] = []any{e, statusEntry("suspension", "5")}
		}, nil, "statusListCredential của mục revocation không trỏ tới danh sách của đơn vị cấp"},
		{"URL sai muc dich (suspension tro revocation)", func(d map[string]any, _ *db.Credential) {
			e := statusEntry("suspension", "5")
			e["statusListCredential"] = "https://vnu.example/api/status/" + issuerA + "/revocation"
			d["credentialStatus"] = []any{statusEntry("revocation", "5"), e}
		}, nil, "statusListCredential của mục suspension không trỏ tới danh sách của đơn vị cấp"},
		{"proofValue trong proof khac ban ghi", nil, func(f *bpFixture) {
			// LUÔN khác bản ghi: đổi ký tự hex đầu (chữ ký ngẫu nhiên có thể bắt đầu bằng "00" nên không dùng tiền tố cố định).
			pv := f.vc.ProofValue
			first := "0"
			if pv[0] == '0' {
				first = "1"
			}
			f.doc["proof"].(map[string]any)["proofValue"] = first + pv[1:]
		}, "proof.proofValue không khớp chữ ký đã ghi"},
		{"noi dung bi sua sau khi ky", nil, func(f *bpFixture) {
			f.doc["credentialSubject"].(map[string]any)["degree"] = "Tien si"
		}, "chữ ký của đơn vị cấp không khớp nội dung văn bằng"},
		{"khoa cong khai issuer khac", nil, func(f *bpFixture) {
			pub, _, _ := ed25519.GenerateKey(nil)
			f.issuer.PublicKeyHex = hex.EncodeToString(pub)
		}, "chữ ký của đơn vị cấp không khớp nội dung văn bằng"},
		{"khong tim thay issuer", nil, func(f *bpFixture) { f.issuer = nil }, "không tìm thấy khoá công khai của đơn vị cấp"},
		{"validUntil lech 1 ms", func(d map[string]any, _ *db.Credential) { d["validUntil"] = "2027-01-01T00:00:00.001Z" }, nil,
			"validUntil không khớp hạn đã ghi"},
		{"validUntil khong phai chuoi", func(d map[string]any, _ *db.Credential) { d["validUntil"] = float64(1798761600000) }, nil,
			"validUntil không khớp hạn đã ghi"},
		{"validUntil khong phan tich duoc", func(d map[string]any, _ *db.Credential) { d["validUntil"] = "mai" }, nil,
			"validUntil không khớp hạn đã ghi"},
		{"thieu validUntil nhung DB co han", func(d map[string]any, _ *db.Credential) { delete(d, "validUntil") }, nil,
			"validUntil không khớp hạn đã ghi"},
		{"co validUntil nhung DB khong co han", func(d map[string]any, vc *db.Credential) { vc.ExpiresAt = nil }, nil,
			"văn bằng có validUntil nhưng bản ghi không có hạn"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newBP(t, c.mut)
			if c.post != nil {
				c.post(f)
			}
			if got := f.problem(); got != c.want {
				t.Fatalf("got %q, mong %q", got, c.want)
			}
		})
	}
}

// Thứ tự kiểm: khi nhiều trường cùng lệch, lý do ĐẦU TIÊN theo thứ tự đặc tả được báo.
func TestBindingProblem_CheckOrder(t *testing.T) {
	f := newBP(t, func(d map[string]any, vc *db.Credential) {
		d["issuer"] = "did:vnu:0x00000000000000000000000000000000000000000000000000000000000000e1"
		d["credentialSubject"] = map[string]any{"id": "x"}
		delete(d, "credentialStatus")
		d["validUntil"] = "2030-01-01T00:00:00Z"
	})
	f.doc["proof"].(map[string]any)["proofValue"] = "lech"
	if got := f.problem(); got != "issuer trong văn bằng không khớp đơn vị cấp đã ghi" {
		t.Errorf("issuer phai di truoc: %q", got)
	}
	f.doc["issuer"] = bpIssuerDID
	if got := f.problem(); got != "credentialSubject.id không khớp người nhận đã ghi" {
		t.Errorf("nguoi nhan phai di truoc status: %q", got)
	}
	f.doc["credentialSubject"] = map[string]any{"id": bpHolderDID}
	if got := f.problem(); got != "thiếu mục credentialStatus revocation" {
		t.Errorf("status phai di truoc chu ky: %q", got)
	}
	f.doc["credentialStatus"] = []any{statusEntry("revocation", "5"), statusEntry("suspension", "5")}
	if got := f.problem(); got != "proof.proofValue không khớp chữ ký đã ghi" {
		t.Errorf("proofValue phai di truoc xac thuc chu ky: %q", got)
	}
	f.doc["proof"].(map[string]any)["proofValue"] = f.vc.ProofValue
	if got := f.problem(); got != "chữ ký của đơn vị cấp không khớp nội dung văn bằng" { // validUntil 2030 + chữ ký cũ
		t.Errorf("chu ky phai di truoc han: %q", got)
	}
}

func TestStatusEntriesMatch(t *testing.T) {
	e := func(idx any) map[string]any { return map[string]any{"statusListIndex": idx} }
	cases := []struct {
		name string
		doc  map[string]any
		want bool
	}{
		{"chuoi so", map[string]any{"credentialStatus": []any{e("5"), e("5")}}, true},
		{"so", map[string]any{"credentialStatus": []any{e(float64(5))}}, true},
		{"mot muc khong phai mang", map[string]any{"credentialStatus": e("5")}, true},
		{"mot muc lech", map[string]any{"credentialStatus": []any{e("5"), e("6")}}, false},
		{"khong co", map[string]any{}, false},
		{"mang rong", map[string]any{"credentialStatus": []any{}}, false},
		{"thieu statusListIndex", map[string]any{"credentialStatus": []any{map[string]any{}}}, false},
		{"phan tu khong phai doi tuong", map[string]any{"credentialStatus": []any{"5"}}, false},
	}
	for _, c := range cases {
		if got := statusEntriesMatch(c.doc, 5); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// Nhánh Data Integrity của bindingProblem: luồng "VC mới" (proof nhúng, proofValue 'z…' khớp bản ghi).
// Một ca mỗi rào của nhánh; các rào từng trường proof nằm ở dataintegrity_test.go.
func TestBindingProblem_DataIntegrity(t *testing.T) {
	mk := func(t *testing.T) *bpFixture {
		f := newBP(t, nil)
		unsigned := dataintegrity.StripProof(f.doc)
		proof := map[string]any{
			"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2026-12-06T01:02:03.000Z",
			"verificationMethod": bpIssuerDID + "#key-1", "proofPurpose": "assertionMethod",
		}
		hd, err := dataintegrity.HashData(unsigned, proof)
		if err != nil {
			t.Fatal(err)
		}
		pv := "z" + dataintegrity.Base58Encode(ed25519.Sign(f.priv, hd))
		proof["proofValue"] = pv
		f.doc["proof"] = proof
		f.vc.ProofValue = pv
		return f
	}
	if p := mk(t).problem(); p != "" {
		t.Fatalf("VC Data Integrity hop le bi bao: %q", p)
	}
	f := mk(t)
	f.doc["credentialSubject"].(map[string]any)["degree"] = "Tien si"
	if got := f.problem(); got != "chữ ký Data Integrity của đơn vị cấp không hợp lệ: chữ ký không khớp nội dung" {
		t.Errorf("noi dung bi sua: %q", got)
	}
	// Hạ cấp: proof.type DI nhưng chữ ký là hex cũ ⇒ không được rơi về đường cũ.
	f = newBP(t, nil)
	f.doc["proof"].(map[string]any)["type"] = "DataIntegrityProof"
	if got := f.problem(); !strings.HasPrefix(got, "chữ ký Data Integrity của đơn vị cấp không hợp lệ") {
		t.Errorf("ha cap: type DI + chu ky hex cu phai bi tu choi o nhanh DI: %q", got)
	}
}
