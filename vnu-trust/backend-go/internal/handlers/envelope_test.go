package handlers

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// ---- 6. assertEnvelope (envelope.go:29-191) ----
// Hình dạng phong bì hợp lệ theo tests/lib/envelope.mjs sealInbox (iv 12 byte, ct 96,
// holder{kid=inboxTag, epk 32, iv 12, wk 48}, issuer{kid=địa chỉ, ...}); thông điệp lỗi đối chiếu
// với tệp mẫu do giao diện dựng (frontend/tests/fixtures/envelope-sample.json, xem TestAssertEnvelope_FrontendFixture).

const envTag = "0x" + "ab12ab12ab12ab12ab12ab12ab12ab12"

func b64n(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }

func holderRec() map[string]any {
	return map[string]any{"kid": envTag, "role": "holder", "epk": b64n(32), "iv": b64n(12), "wk": b64n(48)}
}
func issuerRec() map[string]any {
	return map[string]any{"kid": issuerA, "role": "issuer", "epk": b64n(32), "iv": b64n(12), "wk": b64n(48)}
}

func goodEnv() map[string]any {
	return map[string]any{
		"v": float64(1), "alg": "A256GCM", "aad": "vnu-vc:" + vcIDHashOf("vc-envelope-1"),
		"iv": b64n(12), "ct": b64n(96), "recipients": []any{holderRec(), issuerRec()},
	}
}

func assertGood(env map[string]any) error {
	return assertEnvelope(env, vcIDHashOf("vc-envelope-1"), issuerA, envTag)
}

func TestAssertEnvelopeAccepts(t *testing.T) {
	if err := assertGood(goodEnv()); err != nil {
		t.Fatalf("phong bi hop le bi tu choi: %v", err)
	}
	e := goodEnv()
	e["recipients"].([]any)[1].(map[string]any)["kid"] = "0xA1"
	if err := assertGood(e); err != nil {
		t.Fatalf("kid issuer rut gon phai hop le: %v", err)
	}
	// 4 người nhận (thêm 2 mục issuer khác kid? không: mỗi vai trò đúng 1 khớp). Thêm holder khác kid không khớp inboxTag
	// ⇒ holders vẫn = 1 (chỉ đếm kid == inboxTag): hợp lệ.
	e = goodEnv()
	extra := holderRec()
	extra["kid"] = "0x" + strings.Repeat("cd", 16)
	e["recipients"] = append(e["recipients"].([]any), extra)
	if err := assertGood(e); err != nil {
		t.Fatalf("3 nguoi nhan phai hop le: %v", err)
	}
}

func TestAssertEnvelopeRejects(t *testing.T) {
	const pfx = "Phong bì không hợp lệ: "
	rec := func(e map[string]any, i int) map[string]any { return e["recipients"].([]any)[i].(map[string]any) }
	cases := []struct {
		name string
		mut  func(e map[string]any)
		want string
	}{
		{"truong la o goc", func(e map[string]any) { e["extra"] = 1 }, "phong bì chỉ được có các trường v, alg, aad, iv, ct, recipients"},
		{"thieu truong", func(e map[string]any) { delete(e, "iv") }, "phong bì chỉ được có các trường"},
		{"alg khac", func(e map[string]any) { e["alg"] = "A128GCM" }, "chỉ hỗ trợ v=1, alg=A256GCM"},
		{"v khac", func(e map[string]any) { e["v"] = float64(2) }, "chỉ hỗ trợ v=1, alg=A256GCM"},
		{"v la chuoi", func(e map[string]any) { e["v"] = "1" }, "chỉ hỗ trợ v=1, alg=A256GCM"},
		{"aad cua van bang khac", func(e map[string]any) { e["aad"] = "vnu-vc:" + vcIDHashOf("vc-khac-9999") }, "aad không gắn với văn bằng này"},
		{"iv 11 byte", func(e map[string]any) { e["iv"] = b64n(11) }, "iv phải 12 byte"},
		{"iv 16 byte", func(e map[string]any) { e["iv"] = b64n(16) }, "iv phải 12 byte"},
		{"iv khong phai base64", func(e map[string]any) { e["iv"] = "!!!!" }, "iv phải là base64"},
		{"iv khong phai chuoi", func(e map[string]any) { e["iv"] = float64(12) }, "iv phải là base64"},
		{"ct 15 byte", func(e map[string]any) { e["ct"] = b64n(15) }, "kích thước bản mã ngoài khoảng cho phép"},
		{"ct qua lon", func(e map[string]any) { e["ct"] = b64n(maxEnvelopeCT + 1) }, "kích thước bản mã ngoài khoảng cho phép"},
		{"1 nguoi nhan", func(e map[string]any) { e["recipients"] = []any{holderRec()} }, "cần 2..4 người nhận"},
		{"5 nguoi nhan", func(e map[string]any) {
			r := []any{holderRec(), issuerRec()}
			for i := 0; i < 3; i++ {
				x := holderRec()
				x["kid"] = "0x" + strings.Repeat("0", 31) + string(rune('1'+i))
				r = append(r, x)
			}
			e["recipients"] = r
		}, "cần 2..4 người nhận"},
		{"recipients khong phai mang", func(e map[string]any) { e["recipients"] = "x" }, "cần 2..4 người nhận"},
		{"nguoi nhan co truong la", func(e map[string]any) { rec(e, 0)["x"] = 1 }, "người nhận chỉ được có các trường kid, role, epk, iv, wk"},
		{"nguoi nhan khong phai doi tuong", func(e map[string]any) { e["recipients"] = []any{"a", "b"} }, "người nhận phải là đối tượng"},
		{"role la", func(e map[string]any) { rec(e, 0)["role"] = "admin" }, "role phải là holder hoặc issuer"},
		{"kid holder la dia chi", func(e map[string]any) { rec(e, 0)["kid"] = issuerA }, "kid phải là địa chỉ hoặc nhãn hộp thư"},
		{"kid holder chu hoa", func(e map[string]any) { rec(e, 0)["kid"] = strings.ToUpper(envTag[:2]) + strings.ToUpper(envTag[2:]) }, "kid phải là địa chỉ hoặc nhãn hộp thư"},
		{"kid holder 31 hex", func(e map[string]any) { rec(e, 0)["kid"] = envTag[:len(envTag)-1] }, "kid phải là địa chỉ hoặc nhãn hộp thư"},
		{"kid issuer khong phai dia chi", func(e map[string]any) { rec(e, 1)["kid"] = "khong-phai" }, "kid phải là địa chỉ hoặc nhãn hộp thư"},
		{"kid trung", func(e map[string]any) { rec(e, 1)["role"] = "holder"; rec(e, 1)["kid"] = envTag }, "người nhận trùng lặp"},
		{"wk 47 byte", func(e map[string]any) { rec(e, 0)["wk"] = b64n(47) }, "khoá bọc sai kích thước"},
		{"wk 49 byte", func(e map[string]any) { rec(e, 1)["wk"] = b64n(49) }, "khoá bọc sai kích thước"},
		{"epk 31 byte", func(e map[string]any) { rec(e, 0)["epk"] = b64n(31) }, "khoá bọc sai kích thước"},
		{"iv nguoi nhan 13 byte", func(e map[string]any) { rec(e, 0)["iv"] = b64n(13) }, "khoá bọc sai kích thước"},
		{"holder khong khop inboxTag", func(e map[string]any) { rec(e, 0)["kid"] = "0x" + strings.Repeat("ee", 16) }, "holder không nằm trong danh sách người nhận"},
		{"hai holder, khong ai la issuer", func(e map[string]any) {
			rec(e, 1)["role"] = "holder"
			rec(e, 1)["kid"] = "0x" + strings.Repeat("ee", 16)
		}, "issuer không nằm trong danh sách người nhận"},
		{"issuer khac dia chi", func(e map[string]any) { rec(e, 1)["kid"] = "0xb2" }, "issuer không nằm trong danh sách người nhận"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := goodEnv()
			c.mut(e)
			err := assertGood(e)
			mustErr(t, err, 400, c.want)
			if !strings.HasPrefix(err.Error(), pfx) && !strings.Contains(err.Error(), "chỉ được có") {
				t.Fatalf("thieu tien to: %q", err.Error())
			}
		})
	}
	if err := assertEnvelope("khong-phai-doi-tuong", vcIDHashOf("x"), issuerA, envTag); err == nil || !strings.Contains(err.Error(), "phong bì phải là đối tượng") {
		t.Errorf("doc khong phai object: %v", err)
	}
}

// Thứ tự kiểm trong từng người nhận: epk → iv → wk (như `||` bên TypeScript), để cùng một phong bì
// sai cho cùng một thông điệp ở cả hai backend (bài học #8).
func TestAssertEnvelope_RecipientFieldOrder(t *testing.T) {
	try := func(mut func(r map[string]any)) string {
		e := goodEnv()
		mut(e["recipients"].([]any)[0].(map[string]any))
		err := assertGood(e)
		if err == nil {
			t.Fatal("mong loi")
		}
		return err.Error()
	}
	if got := try(func(r map[string]any) { r["epk"] = "!!"; r["iv"] = b64n(1); r["wk"] = b64n(1) }); !strings.Contains(got, "epk phải là base64") {
		t.Errorf("epk base64 truoc: %q", got)
	}
	if got := try(func(r map[string]any) { r["iv"] = "!!"; r["wk"] = b64n(1) }); !strings.Contains(got, "iv phải là base64") {
		t.Errorf("iv base64 truoc wk: %q", got)
	}
	if got := try(func(r map[string]any) { r["epk"] = b64n(1); r["wk"] = "!!" }); !strings.Contains(got, "khoá bọc sai kích thước") {
		t.Errorf("epk sai kich thuoc phai dung truoc khi xet wk: %q", got)
	}
	if got := try(func(r map[string]any) { r["iv"] = b64n(1); r["wk"] = "!!" }); !strings.Contains(got, "khoá bọc sai kích thước") {
		t.Errorf("iv sai kich thuoc phai dung truoc khi xet wk: %q", got)
	}
	if got := try(func(r map[string]any) { r["wk"] = "!!" }); !strings.Contains(got, "wk phải là base64") {
		t.Errorf("wk: %q", got)
	}
	// Thứ tự cấp phong bì: trường lạ ở gốc đứng trước alg; alg trước aad; aad trước iv; iv trước ct; ct trước số người nhận.
	e := goodEnv()
	e["alg"] = "x"
	e["aad"] = "y"
	e["iv"] = b64n(1)
	e["ct"] = b64n(1)
	e["recipients"] = []any{}
	steps := []struct {
		fix  func()
		want string
	}{
		{func() { e["alg"] = "A256GCM" }, "aad không gắn"},
		{func() { e["aad"] = "vnu-vc:" + vcIDHashOf("vc-envelope-1") }, "iv phải 12 byte"},
		{func() { e["iv"] = b64n(12) }, "kích thước bản mã"},
		{func() { e["ct"] = b64n(96) }, "cần 2..4 người nhận"},
	}
	if err := assertGood(e); err == nil || !strings.Contains(err.Error(), "chỉ hỗ trợ v=1, alg") {
		t.Fatalf("alg phai bao truoc: %v", err)
	}
	for _, s := range steps {
		s.fix()
		if err := assertGood(e); err == nil || !strings.Contains(err.Error(), s.want) {
			t.Fatalf("mong %q, nhan %v", s.want, err)
		}
	}
}

// Mục issuer thứ hai (kid khác địa chỉ issuer) không khớp ⇒ không tính vào issuers, phong bì vẫn hợp lệ.
// Ghi nhận hành vi hiện tại của Go; backend TS cũng đếm theo kid == issuer (envelope.service.ts:84-86).
func TestAssertEnvelope_ExtraIssuerIgnored(t *testing.T) {
	e := goodEnv()
	x := issuerRec()
	x["kid"] = "0xb2"
	e["recipients"] = append(e["recipients"].([]any), x)
	if err := assertGood(e); err != nil {
		t.Fatalf("hanh vi hien tai la chap nhan: %v", err)
	}
}

func TestAssertShareBlob(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"v": float64(1), "alg": "A256GCM", "iv": b64n(12), "ct": b64n(64)}
	}
	if err := assertShareBlob(good()); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mut  func(m map[string]any)
		want string
	}{
		"truong la":  {func(m map[string]any) { m["aad"] = "x" }, "bản trình bày chỉ được có các trường v, alg, iv, ct"},
		"alg":        {func(m map[string]any) { m["alg"] = "x" }, "chỉ hỗ trợ v=1"},
		"iv 11":      {func(m map[string]any) { m["iv"] = b64n(11) }, "iv phải 12 byte"},
		"ct 15":      {func(m map[string]any) { m["ct"] = b64n(15) }, "ngoài khoảng cho phép"},
		"ct qua lon": {func(m map[string]any) { m["ct"] = b64n(maxShareCT + 1) }, "ngoài khoảng cho phép"},
	} {
		m := good()
		c.mut(m)
		mustErr(t, assertShareBlob(m), 400, c.want)
		_ = name
	}
}

func TestIsPublicPinned(t *testing.T) {
	did := map[string]any{"@context": []any{"x"}, "id": "did:vnu:0x0000000000000000000000000000000000000000000000000000000000000001"}
	if !isPublicPinned(did) {
		t.Error("DID Document phai phuc vu cong khai")
	}
	// Phong bì văn bằng, bản trình bày mã hoá, JSON khác ⇒ KHÔNG được phát lại (C4).
	if isPublicPinned(goodEnv()) {
		t.Error("phong bi van bang khong duoc phat lai")
	}
	if isPublicPinned(map[string]any{"v": 1, "alg": "A256GCM", "iv": "x", "ct": "y"}) {
		t.Error("ban trinh bay ma hoa khong duoc phat lai")
	}
	if isPublicPinned(map[string]any{"id": "did:x:1"}) { // thiếu @context
		t.Error("thieu @context")
	}
	if isPublicPinned(map[string]any{"@context": []any{}, "id": "khong-phai-did"}) {
		t.Error("id khong phai did")
	}
	if isPublicPinned("chuoi") || isPublicPinned(nil) {
		t.Error("khong phai object")
	}
}

// Phong bì do CHÍNH giao diện dựng (frontend/src/lib/vcCrypto.ts, ghi bởi
// `tsx tests/vc-crypto-check.ts --write-fixtures`): backend phải chấp nhận, và vẫn từ chối khi aad
// không khớp văn bằng hoặc có trường lạ cạnh bản mã. vc-crypto-check.ts kiểm phong bì giao diện dựng lúc
// chạy có cùng hình dạng với tệp này.
func TestAssertEnvelope_FrontendFixture(t *testing.T) {
	raw, err := os.ReadFile("../../../frontend/tests/fixtures/envelope-sample.json")
	if err != nil {
		t.Fatalf("doc tep mau: %v", err)
	}
	var fx struct {
		VcIdHash string         `json:"vcIdHash"`
		Issuer   string         `json:"issuer"`
		InboxTag string         `json:"inboxTag"`
		Envelope map[string]any `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("tep mau hong: %v", err)
	}
	if err := assertEnvelope(fx.Envelope, fx.VcIdHash, fx.Issuer, fx.InboxTag); err != nil {
		t.Fatalf("phong bi do giao dien dung bi tu choi: %v", err)
	}
	if err := assertEnvelope(fx.Envelope, "0x"+strings.Repeat("00", 32), fx.Issuer, fx.InboxTag); err == nil || !strings.Contains(err.Error(), "aad") {
		t.Fatalf("aad lech van bang phai bi tu choi vi aad, nhan: %v", err)
	}
	extra := map[string]any{"plain": "22028334"}
	for k, v := range fx.Envelope {
		extra[k] = v
	}
	if err := assertEnvelope(extra, fx.VcIdHash, fx.Issuer, fx.InboxTag); err == nil || !strings.Contains(err.Error(), "chỉ được có các trường") {
		t.Fatalf("truong la canh ban ma phai bi tu choi, nhan: %v", err)
	}
}
