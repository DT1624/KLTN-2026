package services

import (
	"regexp"
	"testing"
)

// mockCID phải đúng hình dạng CIDv1 base32: 'b' + 58 ký tự [a-z2-7] (bài học #4); nếu không,
// bộ kiểm CID của chính backend (httpx.CID) từ chối.
var cidRe = regexp.MustCompile(`^b[a-z2-7]{58}$`)

func TestMockCIDShape(t *testing.T) {
	for _, in := range []string{"", "a", "{\"id\":\"did:vnu:0x0000000000000000000000000000000000000000000000000000000000000001\"}", "tiếng Việt", string(make([]byte, 5000))} {
		cid := mockCID([]byte(in))
		if !cidRe.MatchString(cid) {
			t.Errorf("mockCID(%.20q) = %q khong dung dang CIDv1", in, cid)
		}
		if mockCID([]byte(in)) != cid {
			t.Errorf("mockCID khong tat dinh voi %.20q", in)
		}
	}
	if mockCID([]byte("a")) == mockCID([]byte("b")) {
		t.Error("dau vao khac phai ra CID khac")
	}
}

// Bài học #5: append(raw, ...) có thể ghi đè mảng nền khi raw còn sức chứa.
func TestMockCIDDoesNotMutateInput(t *testing.T) {
	backing := []byte("noi dung goc!!XXXXXXXXXXXXXXXXXXXXXXXXXXXX")
	raw := backing[:13]
	want := string(backing)
	a := mockCID(raw)
	if string(backing) != want {
		t.Fatalf("mockCID ghi de mang nen: %q", backing)
	}
	// Cùng nội dung nhưng sức chứa khác nhau phải ra cùng CID.
	if b := mockCID(append([]byte(nil), raw...)); a != b {
		t.Errorf("CID phu thuoc suc chua: %s vs %s", a, b)
	}
}
