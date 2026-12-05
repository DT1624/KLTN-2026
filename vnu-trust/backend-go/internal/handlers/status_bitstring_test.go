package handlers

// Bitstring trong tai lieu BitstringStatusListCredential do dich vu phuc vu.
// Ky vong lay tu W3C Bitstring Status List v1.0 (muc "Bitstring Generation Algorithm" / "Expansion"):
//   encodedList = multibase base64url-no-pad (tien to 'u') cua GZIP(bitstring), bitstring >= 16 KB (131072 bit);
//   chi so 0 la bit TRAI NHAT cua byte 0 (byte i>>3, mat na 0x80>>(i&7)).
// Bit dat o day: 0, 7, 8, 131071 => byte0 = 0x80|0x01 = 0x81, byte1 = 0x80, byte16383 = 0x01, con lai 0.
// Go test hoan toan don vi: fullnode gia + Store tro toi CSDL KHONG chay (EntityByAddress loi => issuer dung DID mac dinh).

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/services"
)

func TestStatusDocumentBitstringW3C(t *testing.T) {
	const addr = "0x00000000000000000000000000000000000000000000000000000000000000bb"
	a, _ := newChainAPI(t, map[string]viewFn{
		"get_status_list": statusListView(bitsHex(0, 7, 8, 131071), bitsHex()),
		"get_list_meta":   fixed(200, []any{true, "9", "1", "0", "3", "1700000000"}),
	})
	// CSDL khong ket noi duoc (cong 1): pgxpool.New lazy, QueryRow loi nhanh; loadStatusData bo qua loi.
	d, err := db.Open(context.Background(), "postgres://x:x@127.0.0.1:1/x?connect_timeout=1")
	if err != nil {
		t.Skipf("khong dung duoc pool gia: %v", err)
	}
	a.Store = services.NewStore(d)

	decode := func(purpose string) []byte {
		t.Helper()
		data, err := a.loadStatusData(context.Background(), addr+"|"+purpose)
		if err != nil {
			t.Fatal(err)
		}
		doc := a.statusDocument("http://svc.test", addr, purpose, data)
		subj := doc["credentialSubject"].(map[string]any)
		enc := subj["encodedList"].(string)
		if !strings.HasPrefix(enc, "u") {
			t.Fatalf("encodedList phai bat dau bang 'u' (multibase base64url), nhan %q", enc[:1])
		}
		if strings.ContainsAny(enc, "+/=") {
			t.Errorf("base64url khong padding, khong co + / =")
		}
		raw, err := base64.RawURLEncoding.DecodeString(enc[1:])
		if err != nil {
			t.Fatalf("giai base64url: %v", err)
		}
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("khong phai gzip: %v", err)
		}
		bits, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("gunzip: %v", err)
		}
		return bits
	}

	bits := decode("revocation")
	if len(bits) != 16384 {
		t.Fatalf("gunzip ra %d byte, W3C/hop dong: 16384", len(bits))
	}
	if bits[0] != 0x81 {
		t.Errorf("byte0 = %#x, mong 0x81 (bit 0 va 7)", bits[0])
	}
	if bits[1] != 0x80 {
		t.Errorf("byte1 = %#x, mong 0x80 (bit 8)", bits[1])
	}
	if bits[16383] != 0x01 {
		t.Errorf("byte16383 = %#x, mong 0x01 (bit 131071)", bits[16383])
	}
	for i := 2; i < 16383; i++ {
		if bits[i] != 0 {
			t.Fatalf("byte %d = %#x, mong 0", i, bits[i])
		}
	}
	// Muc dich suspension doc danh sach KHAC (purpose 1): toan 0.
	if sus := decode("suspension"); len(sus) != 16384 || !bytes.Equal(sus, make([]byte, 16384)) {
		t.Errorf("suspension phai la 16384 byte toan 0")
	}
}
