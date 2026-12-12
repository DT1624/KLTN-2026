package handlers

import (
	"crypto/ed25519"
	"sort"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/disclosure"
)

var sdItems = []any{
	[]any{"AAAAAAAAAAAAAAAAAAAAAA", "vnu:fullName", "Hoàng Thị Ánh Tuyết"},
	[]any{"BBBBBBBBBBBBBBBBBBBBBB", "vnu:gpa", "3.42"},
}

// sdSubject dựng chủ thể dạng tiết lộ chọn lọc cho sdItems.
func sdSubject(t *testing.T) map[string]any {
	t.Helper()
	ds := []string{}
	for _, it := range sdItems {
		d, err := disclosure.Digest(it.([]any))
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, d)
	}
	sort.Strings(ds)
	list := []any{}
	for _, d := range ds {
		list = append(list, d)
	}
	return map[string]any{"id": bpHolderDID, "vnu:sd": map[string]any{"alg": "sha3-256", "digests": list}}
}

// Chữ ký đơn vị cấp phủ bản không có mục thuộc tính: bỏ bớt mục vẫn đạt, sửa khối băm thì không. Cả hai dạng chữ ký.
func TestBindingProblem_SelectiveDisclosure(t *testing.T) {
	sd := func(d map[string]any, _ *db.Credential) { d["credentialSubject"] = sdSubject(t) }
	detached := func() *bpFixture { return newBP(t, sd) }
	embedded := func() *bpFixture {
		f := newBP(t, sd)
		proof := map[string]any{
			"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2026-12-12T01:02:03.000Z",
			"verificationMethod": bpIssuerDID + "#key-1", "proofPurpose": "assertionMethod",
		}
		hd, err := dataintegrity.HashData(f.doc, proof)
		if err != nil {
			t.Fatal(err)
		}
		proof["proofValue"] = "z" + dataintegrity.Base58Encode(ed25519.Sign(f.priv, hd))
		f.doc["proof"], f.vc.ProofValue = proof, proof["proofValue"].(string)
		return f
	}
	for name, mk := range map[string]func() *bpFixture{"tach roi": detached, "Data Integrity": embedded} {
		for _, items := range [][]any{sdItems, sdItems[:1], {}} {
			f := mk()
			f.doc[disclosure.Key] = items
			if p := f.problem(); p != "" {
				t.Errorf("%s, %d mục: %q", name, len(items), p)
			}
		}
		f := mk()
		f.doc[disclosure.Key] = sdItems
		f.doc["credentialSubject"].(map[string]any)["vnu:sd"].(map[string]any)["digests"] = []any{}
		if f.problem() == "" {
			t.Errorf("%s: sửa khối băm phải hỏng chữ ký", name)
		}
	}
}

func TestCheckDisclosures(t *testing.T) {
	vc := func(items ...any) any {
		return map[string]any{"credentialSubject": sdSubject(t), disclosure.Key: items}
	}
	old := map[string]any{"credentialSubject": map[string]any{"id": bpHolderDID, "vnu:gpa": "3.42"}}
	forged := []any{"BBBBBBBBBBBBBBBBBBBBBB", "vnu:gpa", "4.00"}
	cases := []struct {
		name   string
		vcs    []any
		has    bool
		passed bool
		detail string
	}{
		{"chi van bang cu", []any{old}, false, true, ""},
		{"du muc, bot muc, khong muc", []any{vc(sdItems...), vc(sdItems[1]), vc()}, true, true, "3/3"},
		{"van bang cu khong tinh vao tong", []any{old, vc(sdItems[0])}, true, true, "1/1"},
		{"muc gia o van bang thu hai", []any{vc(sdItems[0]), vc(forged)}, true, false, "1/2 văn bằng có thuộc tính khớp băm đã ký. Văn bằng thứ 2: Có mục thuộc tính không khớp"},
		{"van bang cu bi gan muc", []any{map[string]any{"credentialSubject": map[string]any{}, disclosure.Key: []any{}}}, true, false, "0/1"},
		{"phan tu khong phai doi tuong", []any{"x", nil}, false, true, ""},
	}
	for _, c := range cases {
		got, has := checkDisclosures(map[string]any{"verifiableCredential": c.vcs})
		if has != c.has || got.Passed != c.passed || got.Advisory || (c.detail != "" && !strings.HasPrefix(got.Detail, c.detail)) {
			t.Errorf("%s: has=%v %+v", c.name, has, got)
		}
		// Báo cáo được lưu: không chứa tên hay giá trị thuộc tính.
		for _, s := range []string{"vnu:", "3.42", "4.00", "Hoàng"} {
			if strings.Contains(got.Detail, s) {
				t.Errorf("%s: detail lộ %q: %s", c.name, s, got.Detail)
			}
		}
	}
}
