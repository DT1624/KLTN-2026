// Package merkle dựng và kiểm cây Merkle của một lô văn bằng (gói v2, vc_anchor) và đọc bit
// của danh sách trạng thái (W3C Bitstring Status List). PHẢI giống hệt backend TypeScript
// (backend/src/utils/merkle.ts) và giao diện (frontend/src/lib/merkle.ts):
//
//	lá   = SHA3-256(0x00 || contentHash)           contentHash: 32 byte
//	nút  = SHA3-256(0x01 || min(a,b) || max(a,b))  so sánh theo byte; cặp được sắp xếp nên
//	                                               bằng chứng không cần bit vị trí
//	nút lẻ ở cuối mỗi tầng được đẩy lên nguyên; cây 1 lá thì gốc = lá
//
// Mọi giá trị vào/ra là chuỗi hex dạng "0x" + 64 ký tự thường.
package merkle

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/sha3"
)

var (
	leafPrefix = []byte{0x00}
	nodePrefix = []byte{0x01}
)

// sha3 băm nối các đoạn; luôn dựng lát mới, không bao giờ nối thêm vào lát của người gọi
// (append có thể ghi đè mảng nền — bài học #4).
func sha3Parts(parts ...[]byte) []byte {
	h := sha3.New256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

// bytes32 đổi hex 32 byte (có hoặc không có 0x) về byte; lỗi nếu sai độ dài / ký tự.
func bytes32(s string) ([]byte, error) {
	clean := s
	if strings.HasPrefix(clean, "0x") || strings.HasPrefix(clean, "0X") {
		clean = clean[2:]
	}
	if len(clean) != 64 {
		return nil, errors.New("Giá trị Merkle phải là 32 byte hex")
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, errors.New("Giá trị Merkle phải là 32 byte hex")
	}
	return b, nil
}

func toHex(b []byte) string { return "0x" + hex.EncodeToString(b) }

// LeafOf là lá của một văn bằng, từ contentHash (= SHA3-256 của VC tuần tự hoá tất định).
func LeafOf(contentHash string) (string, error) {
	b, err := bytes32(contentHash)
	if err != nil {
		return "", err
	}
	return toHex(sha3Parts(leafPrefix, b)), nil
}

func hashPairBytes(x, y []byte) []byte {
	lo, hi := x, y
	if bytes.Compare(x, y) > 0 {
		lo, hi = y, x
	}
	return sha3Parts(nodePrefix, lo, hi)
}

// HashPair là nút cha của hai nút con (thứ tự đối số không ảnh hưởng).
func HashPair(a, b string) (string, error) {
	x, err := bytes32(a)
	if err != nil {
		return "", err
	}
	y, err := bytes32(b)
	if err != nil {
		return "", err
	}
	return toHex(hashPairBytes(x, y)), nil
}

// BuildTree dựng cây từ các LÁ (đã băm bằng LeafOf). Trả gốc và bằng chứng của từng lá
// (theo đúng thứ tự leaves): danh sách anh em từ tầng thấp lên cao.
func BuildTree(leaves []string) (string, [][]string, error) {
	if len(leaves) == 0 {
		return "", nil, errors.New("Cây Merkle cần ít nhất một lá")
	}
	first := make([][]byte, len(leaves))
	for i, l := range leaves {
		b, err := bytes32(l)
		if err != nil {
			return "", nil, err
		}
		first[i] = b
	}
	levels := [][][]byte{first}
	for len(levels[len(levels)-1]) > 1 {
		cur := levels[len(levels)-1]
		next := make([][]byte, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next = append(next, hashPairBytes(cur[i], cur[i+1]))
			} else {
				next = append(next, cur[i])
			}
		}
		levels = append(levels, next)
	}
	proofs := make([][]string, len(leaves))
	for leafIndex := range leaves {
		proof := []string{}
		idx := leafIndex
		for lvl := 0; lvl < len(levels)-1; lvl++ {
			sibling := idx ^ 1
			if sibling < len(levels[lvl]) {
				proof = append(proof, toHex(levels[lvl][sibling]))
			}
			idx >>= 1
		}
		proofs[leafIndex] = proof
	}
	return toHex(levels[len(levels)-1][0]), proofs, nil
}

// VerifyProof đi từ lá lên gốc theo bằng chứng và so với root. Đầu vào sai định dạng → false.
func VerifyProof(leaf string, proof []string, root string) bool {
	cur, err := bytes32(leaf)
	if err != nil {
		return false
	}
	for _, p := range proof {
		sib, err := bytes32(p)
		if err != nil {
			return false
		}
		cur = hashPairBytes(cur, sib)
	}
	want, err := bytes32(root)
	if err != nil {
		return false
	}
	return bytes.Equal(cur, want)
}

// BitAt là bit thứ i của chuỗi bit theo thứ tự BSL: chỉ số 0 là bit TRÁI NHẤT của byte 0,
// tức byte i>>3, mặt nạ 0x80>>(i&7). Ngoài phạm vi → false.
func BitAt(bits []byte, i int) bool {
	if i < 0 || (i>>3) >= len(bits) {
		return false
	}
	return bits[i>>3]&(0x80>>(uint(i)&7)) != 0
}
