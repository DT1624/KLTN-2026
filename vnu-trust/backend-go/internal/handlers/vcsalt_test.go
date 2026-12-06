package handlers

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/merkle"
)

// Vector chéo ngôn ngữ cho văn bằng có `vnu:salt` (muối cố định, tệp sinh bằng hashlib ở frontend/tests/fixtures/
// gen-vc-salt-vector.py; bộ vc-salt.ts của giao diện kiểm cùng tệp): băm nội dung và lá Merkle của Go phải bằng vector.
func TestVCSaltVector(t *testing.T) {
	raw, err := os.ReadFile("../../../frontend/tests/fixtures/vc-salt-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Salt        string         `json:"salt"`
		Doc         map[string]any `json:"doc"`
		Signed      map[string]any `json:"signed"`
		ContentHash string         `json:"contentHash"`
		Leaf        string         `json:"leaf"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.Doc["vnu:salt"] != fx.Salt || fx.Signed["vnu:salt"] != fx.Salt || fx.Signed["proof"] == nil {
		t.Fatal("vector hỏng: thiếu muối hoặc proof")
	}
	h := auth.SHA3256Hex(dataintegrity.StripProof(fx.Signed))
	if h != fx.ContentHash {
		t.Errorf("contentHash Go %s != vector %s", h, fx.ContentHash)
	}
	leaf, err := merkle.LeafOf(h)
	if err != nil || leaf != fx.Leaf {
		t.Errorf("lá Go %s (%v) != vector %s", leaf, err, fx.Leaf)
	}
	// Muối nằm trong phần băm: đổi muối thì băm đổi.
	d2 := dataintegrity.StripProof(fx.Signed)
	d2["vnu:salt"] = "AAECAwQFBgcICQoLDA0ODg"
	if auth.SHA3256Hex(d2) == fx.ContentHash {
		t.Error("đổi muối mà băm không đổi")
	}
	// Bỏ muối cũng đổi băm.
	d3 := dataintegrity.StripProof(fx.Signed)
	delete(d3, "vnu:salt")
	if auth.SHA3256Hex(d3) == fx.ContentHash {
		t.Error("bỏ muối mà băm không đổi")
	}
}
