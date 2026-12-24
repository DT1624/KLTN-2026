package disclosure

import (
	"encoding/json"
	"math"
	"os"
	"testing"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
)

type fixture struct {
	Digests []struct {
		Name       string
		Disclosure []any
		Digest     string
	}
	ContentHash string
	Cases       []struct {
		Name      string
		VC        map[string]any
		Problem   *string
		Disclosed int
		Hidden    int
	}
}

// Vector sinh bằng hashlib, giao diện đọc cùng tệp (frontend/tests/selective-disclosure-check.ts).
func load(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile("../../../frontend/tests/fixtures/selective-disclosure-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx fixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Digests) < 7 || len(fx.Cases) < 50 {
		t.Fatalf("vector thiếu ca: %d băm, %d ca", len(fx.Digests), len(fx.Cases))
	}
	return fx
}

func TestDigestVectors(t *testing.T) {
	for _, d := range load(t).Digests {
		if got, err := Digest(d.Disclosure); err != nil || got != d.Digest {
			t.Errorf("%s: %s (%v) != %s", d.Name, got, err, d.Digest)
		}
	}
}

func TestCheckVectors(t *testing.T) {
	for _, c := range load(t).Cases {
		want := ""
		if c.Problem != nil {
			want = *c.Problem
		}
		r := Check(c.VC)
		if r.Problem != want || r.Disclosed != c.Disclosed || r.Hidden != c.Hidden {
			t.Errorf("%s: %+v, muốn problem=%q lộ=%d ẩn=%d", c.Name, r, want, c.Disclosed, c.Hidden)
		}
	}
}

// Nội dung băm không đổi khi bỏ bớt mục; Strip giữ proof; không hàm nào sửa đối số.
func TestContent(t *testing.T) {
	fx := load(t)
	before := auth.CanonicalJSON(fx.Cases[0].VC)
	for _, c := range fx.Cases[:4] { // đủ mục, hai mục, rỗng, không có khoá
		if h := auth.SHA3256Hex(Content(c.VC)); h != fx.ContentHash {
			t.Errorf("%s: băm nội dung %s != %s", c.Name, h, fx.ContentHash)
		}
	}
	full := fx.Cases[0].VC
	s := Strip(full)
	if _, has := s[Key]; has || s["proof"] == nil {
		t.Error("Strip phải bỏ đúng các mục thuộc tính và giữ proof")
	}
	if auth.SHA3256Hex(dataintegrity.StripProof(full)) == fx.ContentHash {
		t.Error("vector vô hiệu: bỏ riêng proof mà băm đã khớp")
	}
	if auth.CanonicalJSON(full) != before {
		t.Error("hàm bỏ khoá đã sửa văn bằng gốc")
	}
}

func TestDigestRejectsNonFinite(t *testing.T) {
	if _, err := Digest([]any{"AAAAAAAAAAAAAAAAAAAAAA", "vnu:gpa", math.Inf(1)}); err == nil {
		t.Error("số không hữu hạn phải bị từ chối")
	}
}
