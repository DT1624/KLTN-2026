package merkle

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// Vector tham chieu sinh boi cai dat doc lap trong frontend/scripts/merkle-check.ts
// (sha3_256 truc tiep). Test nay KHONG tu tinh gia tri ky vong: chi doc file vector.
type vectors struct {
	Leaf struct {
		ContentHash string `json:"contentHash"`
		Leaf        string `json:"leaf"`
	} `json:"leaf"`
	Pair struct {
		A, B, Node string
	} `json:"pair"`
	Trees map[string]struct {
		ContentHashes []string   `json:"contentHashes"`
		Leaves        []string   `json:"leaves"`
		Root          string     `json:"root"`
		Proofs        [][]string `json:"proofs"`
	} `json:"trees"`
	Bits struct {
		ByteLength int   `json:"byteLength"`
		Set        []int `json:"set"`
		Unset      []int `json:"unset"`
		OutOfRange []int `json:"outOfRange"`
	} `json:"bits"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../../frontend/scripts/fixtures/merkle-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestLeafAndPair(t *testing.T) {
	v := load(t)
	got, err := LeafOf(v.Leaf.ContentHash)
	if err != nil || got != v.Leaf.Leaf {
		t.Fatalf("LeafOf = %s, %v; want %s", got, err, v.Leaf.Leaf)
	}
	for _, order := range [][2]string{{v.Pair.A, v.Pair.B}, {v.Pair.B, v.Pair.A}} {
		n, err := HashPair(order[0], order[1])
		if err != nil || n != v.Pair.Node {
			t.Fatalf("HashPair = %s, %v; want %s", n, err, v.Pair.Node)
		}
	}
}

func TestTreesMatchVectors(t *testing.T) {
	v := load(t)
	if len(v.Trees) < 6 {
		t.Fatalf("vector file thieu cay: %d", len(v.Trees))
	}
	for name, tr := range v.Trees {
		root, proofs, err := BuildTree(tr.Leaves)
		if err != nil {
			t.Fatalf("n=%s: %v", name, err)
		}
		if root != tr.Root {
			t.Fatalf("n=%s root = %s; want %s", name, root, tr.Root)
		}
		for i, l := range tr.Leaves {
			want := tr.Proofs[i]
			if len(proofs[i]) != len(want) {
				t.Fatalf("n=%s proof[%d] len %d; want %d", name, i, len(proofs[i]), len(want))
			}
			for j := range want {
				if proofs[i][j] != want[j] {
					t.Fatalf("n=%s proof[%d][%d] khac", name, i, j)
				}
			}
			if !VerifyProof(l, want, tr.Root) {
				t.Fatalf("n=%s VerifyProof(%d) = false", name, i)
			}
			// Tu chung minh tu contentHash -> la.
			lf, err := LeafOf(tr.ContentHashes[i])
			if err != nil || lf != l {
				t.Fatalf("n=%s LeafOf(%d) = %s, %v", name, i, lf, err)
			}
		}
	}
}

func TestVerifyProofRejects(t *testing.T) {
	v := load(t)
	tr := v.Trees["5"]
	if VerifyProof(tr.Leaves[0], tr.Proofs[1], tr.Root) {
		t.Fatal("proof cua la khac phai bi tu choi")
	}
	if VerifyProof(tr.Leaves[0], tr.Proofs[0], v.Trees["8"].Root) {
		t.Fatal("goc khac phai bi tu choi")
	}
	if VerifyProof("0x12", tr.Proofs[0], tr.Root) || VerifyProof(tr.Leaves[0], []string{"zz"}, tr.Root) {
		t.Fatal("dinh dang sai phai tra false")
	}
	if len(tr.Proofs[0]) > 0 && VerifyProof(tr.Leaves[0], tr.Proofs[0][:len(tr.Proofs[0])-1], tr.Root) {
		t.Fatal("proof cut bot phai bi tu choi")
	}
	if _, _, err := BuildTree(nil); err == nil {
		t.Fatal("cay rong phai loi")
	}
}

func TestBitAt(t *testing.T) {
	v := load(t)
	bits := make([]byte, v.Bits.ByteLength)
	for _, i := range v.Bits.Set {
		bits[i>>3] |= 0x80 >> (uint(i) & 7)
	}
	for _, i := range v.Bits.Set {
		if !BitAt(bits, i) {
			t.Fatalf("bit %d phai bat", i)
		}
	}
	for _, i := range v.Bits.Unset {
		if BitAt(bits, i) {
			t.Fatalf("bit %d phai tat", i)
		}
	}
	for _, i := range v.Bits.OutOfRange {
		if BitAt(bits, i) {
			t.Fatalf("bit ngoai pham vi %s phai false", strconv.Itoa(i))
		}
	}
	// Bit 0 la bit TRAI NHAT cua byte 0 (0x80), khong phai 0x01.
	if !BitAt([]byte{0x80}, 0) || BitAt([]byte{0x01}, 0) || !BitAt([]byte{0x01}, 7) {
		t.Fatal("thu tu bit BSL sai")
	}
}
