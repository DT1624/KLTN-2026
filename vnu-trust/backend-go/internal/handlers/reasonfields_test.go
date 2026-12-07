package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Đặc tả 138.16: thân nhận ĐÚNG MỘT trong `reason` (chuỗi) hoặc `reasonCode` (số nguyên 0..8; null = vắng).
func decodeReasonBody(t *testing.T, raw string) reasonFields {
	t.Helper()
	var f reasonFields
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatalf("thân %s không giải mã được: %v", raw, err)
	}
	return f
}

func TestParseReasonFields(t *testing.T) {
	const (
		missing = "Thiếu lý do: cần đúng một trong hai trường reason (chuỗi) hoặc reasonCode (số nguyên 0..8)"
		both    = "Chỉ được gửi một trong hai trường reason hoặc reasonCode, không được gửi cả hai"
		badCode = "reasonCode: phải là số nguyên trong khoảng 0..8"
	)
	for _, n := range []string{"0", "1", "4", "8"} {
		r, err := parseReasonFields(decodeReasonBody(t, `{"reasonCode":`+n+`}`), parseReason)
		if err != nil || !r.coded {
			t.Fatalf("reasonCode %s phải hợp lệ, nhận %+v %v", n, r, err)
		}
	}
	r, _ := parseReasonFields(decodeReasonBody(t, `{"reasonCode":4}`), parseReason)
	if r.stored() != "RC04" || r.code != 4 {
		t.Fatalf("stored() = %q, mong RC04", r.stored())
	}
	r, _ = parseReasonFields(decodeReasonBody(t, `{"reasonCode":0}`), parseReason)
	if r.stored() != "RC00" {
		t.Fatalf("stored() = %q, mong RC00", r.stored())
	}
	// Đường cũ: chuỗi, stored() trả đúng chuỗi, không coded.
	r, err := parseReasonFields(decodeReasonBody(t, `{"reason":"  sai thong tin "}`), parseReason)
	if err != nil || r.coded || r.stored() != "sai thong tin" {
		t.Fatalf("đường reason cũ: %+v %v", r, err)
	}
	// null = vắng.
	r, err = parseReasonFields(decodeReasonBody(t, `{"reason":"abc","reasonCode":null}`), parseReason)
	if err != nil || r.coded || r.text != "abc" {
		t.Fatalf("reasonCode null phải coi là vắng: %+v %v", r, err)
	}
	_, err = parseReasonFields(decodeReasonBody(t, `{"reasonCode":null}`), parseReason)
	mustErr(t, err, http.StatusBadRequest, missing)
	_, err = parseReasonFields(decodeReasonBody(t, `{"reason":null,"reasonCode":null}`), parseReason)
	mustErr(t, err, http.StatusBadRequest, missing)

	_, err = parseReasonFields(decodeReasonBody(t, `{}`), parseReason)
	mustErr(t, err, http.StatusBadRequest, missing)
	_, err = parseReasonFields(decodeReasonBody(t, `{"reason":"abc","reasonCode":1}`), parseReason)
	mustErr(t, err, http.StatusBadRequest, both)
	_, err = parseReasonFields(decodeReasonBody(t, `{"reason":"abc","reasonCode":99}`), parseReason)
	mustErr(t, err, http.StatusBadRequest, both) // "cả hai" đứng trước kiểm miền

	for _, bad := range []string{`9`, `-1`, `1.5`, `"1"`, `true`, `[]`, `256`, `{}`, `1e0`} {
		_, err := parseReasonFields(decodeReasonBody(t, `{"reasonCode":`+bad+`}`), parseReason)
		if err == nil {
			t.Fatalf("reasonCode %s lẽ ra bị từ chối", bad)
		}
		mustErr(t, err, http.StatusBadRequest, badCode)
	}
	// Lý do chuỗi sai quy tắc cũ vẫn bị từ chối bằng thông điệp cũ.
	_, err = parseReasonFields(decodeReasonBody(t, `{"reason":"a"}`), parseReason)
	mustErr(t, err, http.StatusBadRequest, "lý do tối thiểu 2 ký tự")
}
