// Package disclosure kiểm tiết lộ chọn lọc từng thuộc tính của văn bằng.
//
// credentialSubject = {id, "vnu:sd": {alg, digests}}; các mục [muối, tên, giá trị] đi kèm ở khoá "vnu:disclosures" cấp
// cao nhất, NGOÀI phần băm và ký. Băm mục = SHA3-256(nhãn ‖ 0x00 ‖ JCS(mục)). Phải khớp
// frontend/src/lib/selectiveDisclosure.ts; cả hai đọc frontend/tests/fixtures/selective-disclosure-vectors.json.
package disclosure

import (
	"encoding/hex"
	"regexp"

	"golang.org/x/crypto/sha3"

	"github.com/vnu-trust/backend-go/internal/dataintegrity"
)

const (
	SDKey         = "vnu:sd"
	Key           = "vnu:disclosures"
	alg           = "sha3-256"
	label         = "vnu-trust/sd/v1"
	maxAttributes = 64
)

var (
	saltRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	// Chỉ tên "vnu:…": chặn id, type, @context, __proto__ và mọi khoá có nghĩa riêng.
	nameRe   = regexp.MustCompile(`^vnu:[A-Za-z][A-Za-z0-9]{0,63}$`)
	digestRe = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
)

// Strip trả bản sao nông của văn bằng không kèm các mục thuộc tính, GIỮ proof: đúng tài liệu đơn vị cấp đã ký.
func Strip(vc map[string]any) map[string]any {
	out := make(map[string]any, len(vc))
	for k, v := range vc {
		if k != Key {
			out[k] = v
		}
	}
	return out
}

// Content là nội dung để băm (lá Merkle) và ký: văn bằng bỏ proof và bỏ "vnu:disclosures".
func Content(vc map[string]any) map[string]any {
	return dataintegrity.StripProof(Strip(vc))
}

// Digest băm một mục thuộc tính; lỗi khi giá trị không biểu diễn được trong JSON.
func Digest(item []any) (string, error) {
	s, err := dataintegrity.JCS(item)
	if err != nil {
		return "", err
	}
	h := sha3.Sum256([]byte(label + "\x00" + s))
	return "0x" + hex.EncodeToString(h[:]), nil
}

// Result là kết quả kiểm; Problem "" nghĩa là đạt và không bao giờ chứa tên hay giá trị thuộc tính.
type Result struct {
	Selective bool
	Disclosed int
	Hidden    int
	Problem   string
}

// wellFormed kiểm hình dạng một mục, trả tên thuộc tính.
func wellFormed(v any) (item []any, name string, ok bool) {
	item, _ = v.([]any)
	if len(item) != 3 || item[2] == nil {
		return nil, "", false
	}
	salt, _ := item[0].(string)
	name, _ = item[1].(string)
	if !saltRe.MatchString(salt) || !nameRe.MatchString(name) || name == SDKey || name == Key {
		return nil, "", false
	}
	return item, name, true
}

// Check kiểm các mục thuộc tính với danh sách băm đã ký; thứ tự và câu lỗi trùng checkDisclosures của giao diện.
func Check(vc map[string]any) Result {
	subj, _ := vc["credentialSubject"].(map[string]any)
	sdRaw, selective := subj[SDKey]
	bad := func(p string) Result { return Result{Selective: selective, Problem: p} }
	raw, has := vc[Key]
	if !selective {
		if has {
			return bad("Có mục thuộc tính kèm theo nhưng văn bằng không dùng dạng tiết lộ chọn lọc.")
		}
		return Result{}
	}
	sd, _ := sdRaw.(map[string]any)
	digests, isList := sd["digests"].([]any)
	if len(sd) != 2 || sd["alg"] != alg || !isList {
		return bad("Khối băm thuộc tính sai cấu trúc.")
	}
	if len(digests) > maxAttributes {
		return bad("Văn bằng có quá nhiều thuộc tính.")
	}
	// Tăng dần nghiêm ngặt: không trùng băm và không lộ thứ tự thuộc tính.
	known := make(map[string]bool, len(digests))
	prev := ""
	for _, d := range digests {
		s, _ := d.(string)
		if !digestRe.MatchString(s) || s <= prev {
			return bad("Danh sách băm thuộc tính sai dạng hoặc không được sắp xếp.")
		}
		known[s] = true
		prev = s
	}
	var items []any
	if has {
		if items, isList = raw.([]any); !isList {
			return bad("Các mục thuộc tính kèm theo sai cấu trúc.")
		}
	}
	if len(items) > len(digests) {
		return bad("Số mục thuộc tính nhiều hơn số băm trong văn bằng.")
	}
	seen := make(map[string]bool, len(items))
	for _, v := range items {
		item, name, ok := wellFormed(v)
		if !ok {
			return bad("Có mục thuộc tính sai cấu trúc hoặc tên không được phép.")
		}
		if _, dup := subj[name]; dup {
			return bad("Có mục thuộc tính đè lên thuộc tính sẵn có của văn bằng.")
		}
		if seen[name] {
			return bad("Có hai mục thuộc tính trùng tên.")
		}
		seen[name] = true
		if d, err := Digest(item); err != nil || !known[d] {
			return bad("Có mục thuộc tính không khớp băm đơn vị cấp đã ký.")
		}
	}
	return Result{Selective: true, Disclosed: len(items), Hidden: len(digests) - len(items)}
}
