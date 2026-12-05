package dataintegrity

// Bộ kiểm eddsa-jcs-2022 bằng CÙNG véc-tơ chính thức (w3c/vc-di-eddsa) mà frontend/tests/data-integrity-check.ts dùng.
// Luồng và rào (mỗi ca một dòng):
//   TestOfficialVectors — JCS, hashData, chữ ký, proofValue ra đúng từng byte so với fixture.
//   TestBase58          — khứ hồi giữ byte 0 đầu và chuỗi rỗng; ký tự lạ bị từ chối.
//   TestJCSRejectsNonFinite — NaN/Inf bị từ chối (auth.CanonicalJSON in "null" sẽ làm hai bên băm khác nhau).
//   TestVerifyRejects   — một ca mỗi rào của Verify (không lặp ca đã có bên giao diện: ở đây chỉ rào RIÊNG của Go).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fxDir = "../../../frontend/tests/fixtures/eddsa-jcs-2022"

func fxText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fxDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func fxJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(fxText(t, name)), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOfficialVectors(t *testing.T) {
	unsigned := fxJSON(t, "unsigned.json")
	signed := fxJSON(t, "signedJCS.json")
	cfg := fxJSON(t, "proofConfigJCS.json")
	kp := fxJSON(t, "keyPair.json")

	if got, _ := JCS(unsigned); got != fxText(t, "canonDocJCS.txt") {
		t.Errorf("JCS(unsigned) != canonDocJCS")
	}
	if got, _ := JCS(cfg); got != fxText(t, "proofCanonJCS.txt") {
		t.Errorf("JCS(proofConfig) != proofCanonJCS")
	}
	// HashData nhận proof (có thể có proofValue) và tự dựng proofConfig; fixture proofConfig đã có @context
	// ⇒ dùng proof của signedJCS (có proofValue, không @context) để đi đúng đường sản phẩm.
	proof := signed["proof"].(map[string]any)
	hd, err := HashData(signed, proof)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(hd) != fxText(t, "combinedHashJCS.txt") {
		t.Errorf("HashData(signed) = %x, mong %s", hd, fxText(t, "combinedHashJCS.txt"))
	}
	hd2, _ := HashData(unsigned, proof)
	if hex.EncodeToString(hd2) != fxText(t, "combinedHashJCS.txt") {
		t.Errorf("HashData(unsigned) khac HashData(signed): proof phai bi bo khoi tai lieu")
	}
	ph := sha256.Sum256([]byte(fxText(t, "proofCanonJCS.txt")))
	if hex.EncodeToString(ph[:]) != fxText(t, "proofHashJCS.txt") {
		t.Errorf("sha256(proofCanon) != proofHashJCS")
	}

	// Khoá: multibase 'z' + base58btc(multicodec 2 byte ‖ 32 byte).
	privRaw, ok := Base58Decode(kp["privateKeyMultibase"].(string)[1:])
	if !ok || len(privRaw) != 34 || privRaw[0] != 0x80 || privRaw[1] != 0x26 {
		t.Fatalf("privateKeyMultibase khong phai 0x8026+32 byte")
	}
	pubRaw, ok := Base58Decode(kp["publicKeyMultibase"].(string)[1:])
	if !ok || len(pubRaw) != 34 {
		t.Fatalf("publicKeyMultibase sai")
	}
	priv := ed25519.NewKeyFromSeed(privRaw[2:])
	if hex.EncodeToString(priv.Public().(ed25519.PublicKey)) != hex.EncodeToString(pubRaw[2:]) {
		t.Errorf("khoa cong khai suy tu khoa rieng != publicKeyMultibase")
	}
	sig := ed25519.Sign(priv, hd)
	if hex.EncodeToString(sig) != fxText(t, "sigHexJCS.txt") {
		t.Errorf("chu ky != sigHexJCS")
	}
	if "z"+Base58Encode(sig) != fxText(t, "sigBTC58JCS.txt") {
		t.Errorf("proofValue != sigBTC58JCS")
	}
	if err := CheckSignature(signed, pubRaw[2:]); err != nil {
		t.Errorf("CheckSignature(signedJCS): %v", err)
	}
	// Sửa một ký tự thân tài liệu ⇒ chữ ký sai (đúng lý do, không phải lỗi dạng).
	signed["name"] = "Alumni Credentiaf"
	if err := CheckSignature(signed, pubRaw[2:]); err == nil || !strings.Contains(err.Error(), "không khớp") {
		t.Errorf("sua noi dung phai bao chu ky khong khop: %v", err)
	}
}

func TestBase58(t *testing.T) {
	cases := [][]byte{{}, {0}, {0, 0, 1}, {0, 0xff, 0}, {0xff, 0xff}}
	for _, b := range cases {
		enc := Base58Encode(b)
		back, ok := Base58Decode(enc)
		if !ok || hex.EncodeToString(back) != hex.EncodeToString(b) {
			t.Errorf("khu hoi %x -> %q -> %x ok=%v", b, enc, back, ok)
		}
	}
	if Base58Encode([]byte{0, 0, 1}) != "112" || Base58Encode(nil) != "" {
		t.Errorf("byte 0 dau phai thanh '1', rong phai thanh rong")
	}
	for _, bad := range []string{"0", "O", "I", "l", "1O1"} {
		if _, ok := Base58Decode(bad); ok {
			t.Errorf("ky tu la %q phai bi tu choi", bad)
		}
	}
}

func TestJCSRejectsNonFinite(t *testing.T) {
	for name, v := range map[string]any{
		"NaN":             map[string]any{"a": math.NaN()},
		"+Inf":            []any{math.Inf(1)},
		"-Inf long":       map[string]any{"a": []any{map[string]any{"b": math.Inf(-1)}}},
		"json.Number lon": map[string]any{"a": json.Number("1e999")},
	} {
		if _, err := JCS(v); err == nil || !strings.Contains(err.Error(), "không hữu hạn") {
			t.Errorf("%s: phai bi tu choi, got %v", name, err)
		}
	}
	if got, err := JCS(map[string]any{"b": 1.0, "a": "x"}); err != nil || got != `{"a":"x","b":1}` {
		t.Errorf("JCS thuong: %q %v", got, err)
	}
}

func TestVerifyRejects(t *testing.T) {
	const did = "did:vnu:0x00000000000000000000000000000000000000000000000000000000000000a1"
	pub, priv, _ := ed25519.GenerateKey(nil)
	mk := func(patch map[string]any) map[string]any {
		doc := map[string]any{"@context": []any{"https://www.w3.org/ns/credentials/v2"}, "issuer": did, "x": "y"}
		proof := map[string]any{"type": ProofType, "cryptosuite": Cryptosuite, "created": "2026-12-06T01:02:03Z",
			"verificationMethod": did + "#key-1", "proofPurpose": "assertionMethod"}
		hd, _ := HashData(doc, proof)
		proof["proofValue"] = "z" + Base58Encode(ed25519.Sign(priv, hd))
		for k, v := range patch {
			proof[k] = v
		}
		doc["proof"] = proof
		return doc
	}
	if err := Verify(mk(nil), pub, "assertionMethod", did); err != nil {
		t.Fatalf("hop le: %v", err)
	}
	cases := []struct {
		name  string
		doc   map[string]any
		pub   []byte
		purp  string
		ctrl  string
		wants string
	}{
		{"type sai", mk(map[string]any{"type": "Ed25519Signature2020"}), pub, "assertionMethod", did, "proof.type"},
		{"cryptosuite sai", mk(map[string]any{"cryptosuite": "eddsa-rdfc-2022"}), pub, "assertionMethod", did, "proof.cryptosuite"},
		{"created sai dang", mk(map[string]any{"created": "2026-12-06 01:02:03"}), pub, "assertionMethod", did, "proof.created"},
		{"purpose sai", mk(nil), pub, "authentication", did, "proof.proofPurpose"},
		{"verificationMethod khac DID", mk(nil), pub, "assertionMethod", strings.Replace(did, "a1", "b1", 1), "proof.verificationMethod"},
		{"verificationMethod #key-2", mk(map[string]any{"verificationMethod": did + "#key-2"}), pub, "assertionMethod", did, "proof.verificationMethod"},
		{"controller rong", mk(nil), pub, "assertionMethod", "", "proof.verificationMethod"},
		{"proofValue khong 'z'", mk(map[string]any{"proofValue": "abc"}), pub, "assertionMethod", did, "bắt đầu bằng 'z'"},
		{"proofValue sai do dai", mk(map[string]any{"proofValue": "z1111"}), pub, "assertionMethod", did, "64 byte"},
		// Rao do dai (chong base58 O(n^2)): 101 ky tu da bi chan TRUOC khi giai ma, thong diep rieng.
		{"proofValue > 100 ky tu", mk(map[string]any{"proofValue": "z" + strings.Repeat("2", 100)}), pub, "assertionMethod", did, "proofValue quá dài"},
		{"khoa 31 byte", mk(nil), pub[:31], "assertionMethod", did, "khoá công khai"},
		{"khoa khac", mk(nil), func() []byte { p, _, _ := ed25519.GenerateKey(nil); return p }(), "assertionMethod", did, "không khớp nội dung"},
	}
	for _, c := range cases {
		err := Verify(c.doc, c.pub, c.purp, c.ctrl)
		if err == nil || !strings.Contains(err.Error(), c.wants) {
			t.Errorf("%s: mong loi chua %q, got %v", c.name, c.wants, err)
		}
	}
	if err := Verify(map[string]any{"x": 1}, pub, "assertionMethod", did); err == nil || !strings.Contains(err.Error(), "thiếu proof") {
		t.Errorf("khong co proof: %v", err)
	}
}
