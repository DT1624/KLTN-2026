package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/db"
)

// Vector ký bằng Python (frontend/tests/fixtures/gen-status-list-vector.py), dùng chung với bài .ts.
type statusVector struct {
	PrivateKeyHex string          `json:"privateKeyHex"`
	PublicKeyHex  string          `json:"publicKeyHex"`
	Address       string          `json:"address"`
	DID           string          `json:"did"`
	Indices       []int           `json:"indices"`
	Doc           signedStatusDoc `json:"doc"`
}

func loadStatusVector(t *testing.T) (statusVector, *db.Entity, ed25519.PrivateKey) {
	t.Helper()
	raw, err := os.ReadFile("../../../frontend/tests/fixtures/status-list-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v statusVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(v.PrivateKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	return v, &db.Entity{Address: v.Address, DID: v.DID, PublicKeyHex: v.PublicKeyHex}, ed25519.NewKeyFromSeed(seed)
}

// resign ký lại tài liệu sau khi sửa, để ca từ chối đỏ vì đúng rào cần kiểm chứ không vì chữ ký.
func resign(t *testing.T, doc *signedStatusDoc, key ed25519.PrivateKey) {
	t.Helper()
	raw, _ := json.Marshal(doc)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	hd, err := dataintegrity.HashData(m, m["proof"].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	doc.Proof.ProofValue = "z" + dataintegrity.Base58Encode(ed25519.Sign(key, hd))
}

func encodedOf(raw []byte) string {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return "u" + base64.RawURLEncoding.EncodeToString(buf.Bytes())
}

func rawBits(set ...int) []byte {
	b, _ := hex.DecodeString(bitsHex(set...)[2:])
	return b
}

func TestSignedStatusVector(t *testing.T) {
	v, ent, _ := loadStatusVector(t)
	s, err := checkSignedStatus(v.Doc, ent)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.bits, rawBits(v.Indices...)) {
		t.Fatal("dải bit giải nén khác các chỉ số của vector")
	}
	// Byte nén của Go khác Python: so byte nén sẽ từ chối nhầm, phải so dải bit.
	if encodedOf(s.bits) == v.Doc.Subject.EncodedList {
		t.Error("vector không còn chứng minh được hai bộ nén cho byte khác nhau")
	}
	if got := s.validUntil.Format(time.RFC3339); got != "2026-12-26T00:00:00Z" {
		t.Errorf("validUntil = %s", got)
	}
}

func TestSignedStatusRejects(t *testing.T) {
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	cases := []struct {
		name, want string
		edit       func(d *signedStatusDoc)
		key        ed25519.PrivateKey // nil = ký lại bằng đúng khoá đơn vị
		keepSig    bool
	}{
		{name: "người khác ký", want: "chữ ký không khớp nội dung", key: other, edit: func(*signedStatusDoc) {}},
		{name: "sửa dải bit sau khi ký", want: "chữ ký không khớp nội dung", keepSig: true,
			edit: func(d *signedStatusDoc) { d.Subject.EncodedList = encodedOf(rawBits()) }},
		{name: "issuer khác", want: "issuer phải là DID", edit: func(d *signedStatusDoc) { d.Issuer = "did:vnu:0x" + strings.Repeat("c", 64) }},
		{name: "khoá ký của DID khác", want: "verificationMethod không khớp",
			edit: func(d *signedStatusDoc) {
				d.Proof.VerificationMethod = "did:vnu:0x" + strings.Repeat("c", 64) + "#key-1"
			}},
		{name: "ký với mục đích authentication", want: "proofPurpose phải là assertionMethod",
			edit: func(d *signedStatusDoc) { d.Proof.ProofPurpose = "authentication" }},
		{name: "id của đơn vị khác", want: "id không trỏ tới", edit: func(d *signedStatusDoc) {
			d.ID = "https://example.edu.vn/api/status/0x" + strings.Repeat("c", 64) + "/revocation"
			d.Subject.ID = d.ID + "#list"
		}},
		{name: "id có truy vấn", want: "id không trỏ tới", edit: func(d *signedStatusDoc) {
			d.ID = "https://example.edu.vn/?x=" + strings.TrimPrefix(d.ID, "https://example.edu.vn")
			d.Subject.ID = d.ID + "#list"
		}},
		{name: "credentialSubject.id lệch", want: "id không trỏ tới", edit: func(d *signedStatusDoc) { d.Subject.ID = d.ID }},
		{name: "nhầm mục đích với id", want: "id không trỏ tới", edit: func(d *signedStatusDoc) { d.Subject.StatusPurpose = "suspension" }},
		{name: "mục đích lạ", want: "statusPurpose phải là", edit: func(d *signedStatusDoc) { d.Subject.StatusPurpose = "refresh" }},
		{name: "ngữ cảnh lạ", want: "@context phải là", edit: func(d *signedStatusDoc) { d.Context = append(d.Context, "https://x.test") }},
		{name: "loại sai", want: "type của tài liệu", edit: func(d *signedStatusDoc) { d.Type = []string{"VerifiableCredential"} }},
		{name: "loại chủ thể sai", want: "type của tài liệu", edit: func(d *signedStatusDoc) { d.Subject.Type = "BitstringStatusListEntry" }},
		{name: "ttl khác", want: "ttl phải là 5000", edit: func(d *signedStatusDoc) { d.Subject.TTL = 86400000 }},
		{name: "hạn 30 ngày + 1 giây", want: "không quá 30 ngày", edit: func(d *signedStatusDoc) { d.ValidUntil = "2027-01-11T00:00:01.000Z" }},
		{name: "hạn trước lúc ký", want: "phải sau thời điểm ký", edit: func(d *signedStatusDoc) { d.ValidUntil = d.ValidFrom }},
		{name: "thiếu validUntil", want: "ISO 8601", edit: func(d *signedStatusDoc) { d.ValidUntil = "" }},
		{name: "encodedList quá dài", want: "dài quá 24576", edit: func(d *signedStatusDoc) { d.Subject.EncodedList = "u" + strings.Repeat("A", 24576) }},
		{name: "thiếu tiền tố u", want: "base64url không đệm", edit: func(d *signedStatusDoc) { d.Subject.EncodedList = d.Subject.EncodedList[1:] }},
		{name: "không phải GZIP", want: "không phải dữ liệu GZIP", edit: func(d *signedStatusDoc) { d.Subject.EncodedList = "uAAAA" }},
		{name: "thiếu một byte", want: "đúng 16384 byte", edit: func(d *signedStatusDoc) { d.Subject.EncodedList = encodedOf(make([]byte, 16383)) }},
		{name: "thừa một byte", want: "đúng 16384 byte", edit: func(d *signedStatusDoc) { d.Subject.EncodedList = encodedOf(make([]byte, 16385)) }},
		{name: "bom nén 15 MB", want: "đúng 16384 byte", edit: func(d *signedStatusDoc) { d.Subject.EncodedList = encodedOf(make([]byte, 15<<20)) }},
		{name: "GZIP cụt", want: "đúng 16384 byte", edit: func(d *signedStatusDoc) {
			raw, _ := base64.RawURLEncoding.DecodeString(d.Subject.EncodedList[1:])
			d.Subject.EncodedList = "u" + base64.RawURLEncoding.EncodeToString(raw[:len(raw)-8])
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, ent, key := loadStatusVector(t)
			c.edit(&v.Doc)
			if c.key != nil {
				key = c.key
			}
			if !c.keepSig {
				resign(t, &v.Doc, key)
			}
			_, err := checkSignedStatus(v.Doc, ent)
			mustErr(t, err, 400, c.want)
		})
	}
	// Đối chứng: đúng 30 ngày thì được nhận.
	v, ent, key := loadStatusVector(t)
	v.Doc.ValidUntil = "2027-01-11T00:00:00.000Z"
	resign(t, &v.Doc, key)
	if _, err := checkSignedStatus(v.Doc, ent); err != nil {
		t.Errorf("hạn đúng 30 ngày phải được nhận: %v", err)
	}
}

// Bom nén phải dừng ở ngưỡng, không cấp phát theo kích thước sau giải nén.
func TestInflateStatusListBounded(t *testing.T) {
	bomb := encodedOf(make([]byte, 15<<20))
	if len(bomb) > maxEncodedList {
		t.Fatalf("bom dài %d ký tự, phải lọt được trần độ dài để kiểm rào giải nén", len(bomb))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := inflateStatusList(bomb)
	runtime.ReadMemStats(&after)
	mustErr(t, err, 400, "đúng 16384 byte")
	if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
		t.Errorf("giải nén cấp phát %d byte cho bom 15 MB, mong dưới 1 MB", got)
	}
}

func TestSignedStatusState(t *testing.T) {
	v, ent, _ := loadStatusVector(t)
	s, err := checkSignedStatus(v.Doc, ent)
	if err != nil {
		t.Fatal(err)
	}
	same := rawBits(v.Indices...)
	in := s.validUntil.Add(-time.Second)
	for _, c := range []struct {
		name, want string
		s          *signedStatus
		bits       []byte
		now        time.Time
	}{
		{"chưa có", "none", nil, same, in},
		{"khớp chuỗi, còn hạn", "current", s, same, in},
		{"thu hồi thêm một chỉ số", "stale", s, rawBits(append([]int{42}, v.Indices...)...), in},
		{"không đọc được chuỗi", "stale", s, nil, in},
		{"bản lưu không còn hợp lệ", "stale", &signedStatus{}, nil, in},
		{"đúng thời điểm hết hạn", "expired", s, same, s.validUntil},
	} {
		if got := c.s.state(c.bits, c.now); got != c.want {
			t.Errorf("%s: %s, mong %s", c.name, got, c.want)
		}
	}
}

func TestKeyedCacheInvalidate(t *testing.T) {
	n := 0
	k := newKeyedCache(time.Hour, func(context.Context, string) (map[string]any, error) {
		n++
		return map[string]any{"n": n}, nil
	})
	get := func() any { v, _ := k.Get(ctx(), "a"); return v["n"] }
	k.Invalidate("a") // khoá chưa có: không làm gì
	if get() != 1 || get() != 1 {
		t.Fatal("trong hạn đệm phải trả giá trị cũ")
	}
	k.Invalidate("b")
	if get() != 1 {
		t.Error("bỏ khoá khác không được ảnh hưởng")
	}
	k.Invalidate("a")
	if get() != 2 {
		t.Error("sau Invalidate phải tính lại")
	}
	if chain.StatusListBytes != 16384 {
		t.Error("độ dài dải bit đổi: sửa statusListDoc.ts cho khớp")
	}
}

// Đồng hồ trình duyệt nhanh tối đa 5 phút vẫn được NHẬN bản ký, nhưng chưa tới validFrom thì chưa được phát.
func TestSignedStatusNotServedBeforeValidFrom(t *testing.T) {
	from := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	bits := []byte{1, 2, 3}
	s := &signedStatus{validFrom: from, validUntil: from.Add(24 * time.Hour), bits: bits}
	for _, c := range []struct {
		name string
		s    *signedStatus
		bits []byte
		now  time.Time
		want bool
	}{
		{"một mili giây trước validFrom", s, bits, from.Add(-time.Millisecond), false},
		{"đúng validFrom", s, bits, from, true},
		{"hết hạn", s, bits, s.validUntil, false},
		{"lệch chuỗi", s, []byte{1}, from, false},
		{"chưa có bản ký", nil, bits, from, false},
	} {
		if got := c.s.servable(c.bits, c.now); got != c.want {
			t.Errorf("%s: %v, mong %v", c.name, got, c.want)
		}
	}
}
