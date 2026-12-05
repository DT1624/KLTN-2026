// Package dataintegrity cài W3C Data Integrity với cryptosuite eddsa-jcs-2022 (VC-DI-EDDSA):
// proof nhúng trong tài liệu, chữ ký Ed25519 trên SHA-256(JCS(proofConfig)) ‖ SHA-256(JCS(doc bỏ proof)),
// proofValue = "z" + base58btc(chữ ký). Phải khớp từng byte với frontend/src/lib/dataIntegrity.ts.
package dataintegrity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
)

const (
	ProofType   = "DataIntegrityProof"
	Cryptosuite = "eddsa-jcs-2022"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// Base58Decode giải base58btc (bảng chữ của Bitcoin); ok=false nếu có ký tự lạ.
func Base58Decode(s string) ([]byte, bool) {
	n := new(big.Int)
	base := big.NewInt(58)
	for _, ch := range s {
		i := strings.IndexRune(base58Alphabet, ch)
		if i < 0 {
			return nil, false
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(i)))
	}
	out := n.Bytes()
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	return append(make([]byte, zeros), out...), true
}

// Base58Encode mã hoá base58btc; mỗi byte 0 đứng đầu thành một ký tự '1'.
func Base58Encode(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	n := new(big.Int).SetBytes(b)
	base := big.NewInt(58)
	mod := new(big.Int)
	var rev []byte
	for n.Sign() > 0 {
		n.DivMod(n, base, mod)
		rev = append(rev, base58Alphabet[mod.Int64()])
	}
	out := make([]byte, 0, zeros+len(rev))
	for i := 0; i < zeros; i++ {
		out = append(out, '1')
	}
	for i := len(rev) - 1; i >= 0; i-- {
		out = append(out, rev[i])
	}
	return string(out)
}

// checkFinite từ chối số không biểu diễn được trong JSON: CanonicalJSON in "null" cho
// NaN/Inf, sẽ làm hai bên băm khác nhau mà không ai hay.
func checkFinite(v any) error {
	switch t := v.(type) {
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return errors.New("JCS: số không hữu hạn (NaN/Infinity)")
		}
	case json.Number:
		f, err := t.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return errors.New("JCS: số không hữu hạn (NaN/Infinity)")
		}
	case []any:
		for _, e := range t {
			if err := checkFinite(e); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, e := range t {
			if err := checkFinite(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// JCS: RFC 8785 qua auth.CanonicalJSON (cùng bất biến với băm nội dung), thêm rào số không hữu hạn.
func JCS(v any) (string, error) {
	if err := checkFinite(v); err != nil {
		return "", err
	}
	return auth.CanonicalJSON(v), nil
}

// StripProof trả bản sao nông của doc không có "proof".
func StripProof(doc map[string]any) map[string]any {
	out := make(map[string]any, len(doc))
	for k, v := range doc {
		if k != "proof" {
			out[k] = v
		}
	}
	return out
}

// HashData = SHA-256(JCS(proofConfig)) ‖ SHA-256(JCS(doc bỏ proof)), 64 byte.
// proofConfig = proof bỏ proofValue + "@context" của tài liệu.
func HashData(doc map[string]any, proof map[string]any) ([]byte, error) {
	cfg := make(map[string]any, len(proof)+1)
	for k, v := range proof {
		if k != "proofValue" {
			cfg[k] = v
		}
	}
	if c, has := doc["@context"]; has {
		cfg["@context"] = c
	}
	cj, err := JCS(cfg)
	if err != nil {
		return nil, err
	}
	dj, err := JCS(StripProof(doc))
	if err != nil {
		return nil, err
	}
	ch, dh := sha256.Sum256([]byte(cj)), sha256.Sum256([]byte(dj))
	return append(ch[:], dh[:]...), nil
}

// CheckSignature kiểm riêng phần mật mã (không kiểm các trường proof): proofValue 'z' → 64 byte,
// Ed25519 trên hashData. Tách ra để chạy véc-tơ chính thức (verificationMethod là did:key).
func CheckSignature(doc map[string]any, pub []byte) error {
	proof, ok := doc["proof"].(map[string]any)
	if !ok {
		return errors.New("thiếu proof")
	}
	pv, _ := proof["proofValue"].(string)
	if !strings.HasPrefix(pv, "z") {
		return errors.New("proofValue phải bắt đầu bằng 'z' (base58btc)")
	}
	// Chữ ký 64 byte dài ~88 ký tự base58; chặn độ dài trước khi giải (O(n^2)).
	if len(pv) > 100 {
		return errors.New("proofValue quá dài")
	}
	sig, ok := Base58Decode(pv[1:])
	if !ok || len(sig) != ed25519.SignatureSize {
		return errors.New("proofValue không phải chữ ký Ed25519 64 byte")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("khoá công khai không hợp lệ")
	}
	hd, err := HashData(doc, proof)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), hd, sig) {
		return errors.New("chữ ký không khớp nội dung")
	}
	return nil
}

// Verify kiểm proof nhúng: type, cryptosuite, created (dateTimeStamp), proofPurpose,
// verificationMethod = controllerDID#key-1, rồi chữ ký bằng khoá đã ràng với controller.
func Verify(doc map[string]any, pub []byte, purpose, controllerDID string) error {
	proof, ok := doc["proof"].(map[string]any)
	if !ok {
		return errors.New("thiếu proof")
	}
	if proof["type"] != ProofType {
		return fmt.Errorf("proof.type phải là %s", ProofType)
	}
	if proof["cryptosuite"] != Cryptosuite {
		return fmt.Errorf("proof.cryptosuite phải là %s", Cryptosuite)
	}
	created, _ := proof["created"].(string)
	if _, err := time.Parse(time.RFC3339, created); err != nil {
		return errors.New("proof.created không phải dateTimeStamp")
	}
	if proof["proofPurpose"] != purpose {
		return fmt.Errorf("proof.proofPurpose phải là %s", purpose)
	}
	if vm, _ := proof["verificationMethod"].(string); controllerDID == "" || vm != controllerDID+"#key-1" {
		return errors.New("proof.verificationMethod không khớp DID#key-1 của người ký")
	}
	return CheckSignature(doc, pub)
}
