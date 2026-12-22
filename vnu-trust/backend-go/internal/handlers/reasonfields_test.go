package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Dac ta v3 (THIET-KE-V3 muc 1.2, p2-ban-do-go): ly do LUON la ma u8 0..8 o API (`reasonCode`); truong
// `reason` chu khong con - decoder strict tra 400 "truong la". Thay cho parseReasonFields (reason|reasonCode,
// 138.16): hai duong "mot trong hai" khong con ton tai nen cac ca "ca hai", "thieu ca hai" bo.

func decodeCode(t *testing.T, raw string) reasonCodeField {
	t.Helper()
	var f reasonCodeField
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatalf("than %s khong giai ma duoc: %v", raw, err)
	}
	return f
}

func TestParseReasonCode(t *testing.T) {
	const (
		missing = "Thiếu reasonCode (số nguyên 0..8)"
		badCode = "reasonCode: phải là số nguyên trong khoảng 0..8"
	)
	for n := 0; n <= 8; n++ {
		raw := `{"reasonCode":` + string(rune('0'+n)) + `}`
		got, err := parseReasonCode(decodeCode(t, raw))
		if err != nil || got != n {
			t.Fatalf("%s: got %d err %v", raw, got, err)
		}
	}
	// vang / null => 400 "Thieu"
	for _, raw := range []string{`{}`, `{"reasonCode":null}`} {
		_, err := parseReasonCode(decodeCode(t, raw))
		mustErr(t, err, 400, missing)
	}
	// ngoai mien hoac sai kieu => 400 "phai la so nguyen"
	for _, v := range []string{"9", "-1", "99", "1.5", `"1"`, "true", "[]", `""`, "1e0"} {
		_, err := parseReasonCode(decodeCode(t, `{"reasonCode":`+v+`}`))
		mustErr(t, err, 400, badCode)
	}
	// Ma hop dong khop reasonAudit: "RC" + 2 chu so.
	for n, want := range map[int]string{0: "RC00", 4: "RC04", 5: "RC05", 8: "RC08"} {
		if got := reasonAudit(n); got != want {
			t.Errorf("reasonAudit(%d) = %q, mong %q", n, got, want)
		}
	}
}

// Truong `reason` chu bi tu choi o moi tuyen nhan {reasonCode, txHash}: decoder strict => 400 truong la.
func TestReasonTextFieldIsUnknownField(t *testing.T) {
	tx := `"0x` + strings.Repeat("ab", 32) + `"`
	for name, body := range map[string]string{
		"reason chu thay reasonCode": `{"reason":"sai thong tin","txHash":` + tx + `}`,
		"ca hai":                     `{"reason":"abc","reasonCode":1,"txHash":` + tx + `}`,
	} {
		var b struct {
			reasonCodeField
			TxHash string `json:"txHash"`
		}
		err := httpx.DecodeJSON(httptest.NewRequest("POST", "/", strings.NewReader(body)), &b)
		mustErr(t, err, 400, `unknown field "reason"`)
		_ = name
	}
	// Tuyen trang thai quan tri vien / issuer.
	var sb statusReasonTxBody
	err := httpx.DecodeJSON(httptest.NewRequest("POST", "/", strings.NewReader(`{"status":"suspended","reason":"x","txHash":`+tx+`}`)), &sb)
	mustErr(t, err, 400, `unknown field "reason"`)
}
