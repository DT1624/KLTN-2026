package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Vòng 143 (B3): "Kích hoạt lại nhiều văn bằng". Đặc tả: .run/143/SPEC.md mục B3.
// Nguồn kỳ vọng độc lập: contracts-v2/sources/status_list.move — ACTION_REVOKE = 0, ACTION_SUSPEND = 1,
// ACTION_REINSTATE = 2 (u8 trong StatusChangedEvent). Test dùng số nguyên trực tiếp (không tham chiếu
// chain.ActionReinstate) để chỉ đỏ vì CHƯA CÓ hành vi, không đỏ vì lỗi dựng.

func TestR143BatchChangedIndicesReinstate(t *testing.T) {
	a, _ := newChainAPI(t, nil)
	ev := func(action any, changed any) map[string]any {
		return map[string]any{"issuer": "0xa1", "action": action, "changed": changed, "skipped": []any{}, "reason": "0x", "by": "0xa1", "at": "1"}
	}
	// action 2 + "reinstate": sự kiện hợp lệ, lấy chỉ số đã đổi.
	got, err := a.batchChangedIndices(txWithEvent(t, statusEvType, ev(float64(2), []any{"4", "8"})), issuerA, "reinstate")
	if err != nil || len(got) != 2 || !got[4] || !got[8] {
		t.Fatalf("R143 reinstate với sự kiện action=2: got %v err %v, mong {4,8} không lỗi", got, err)
	}
	// action 1 (suspend) cho yêu cầu reinstate: PHẢI bị từ chối (như các ca tamper của suspend).
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev(float64(1), []any{"4"})), issuerA, "reinstate")
	mustErr(t, err, 400, "StatusChangedEvent không khớp")
	// action 0 (revoke) cho yêu cầu reinstate: từ chối.
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev(float64(0), []any{"4"})), issuerA, "reinstate")
	mustErr(t, err, 400, "StatusChangedEvent không khớp")
	// Chiều ngược: sự kiện reinstate (2) không được coi là suspend.
	_, err = a.batchChangedIndices(txWithEvent(t, statusEvType, ev(float64(2), []any{"4"})), issuerA, "suspend")
	mustErr(t, err, 400, "StatusChangedEvent không khớp")
}

func TestR143CanApplyReinstate(t *testing.T) {
	// status_list::can_apply cho reinstate: chỉ áp lên văn bằng ĐANG tạm ngưng và chưa thu hồi.
	cases := []struct {
		status string
		want   bool
	}{{"suspended", true}, {"active", false}, {"revoked", false}}
	for _, c := range cases {
		if got := canApply(&db.Credential{Status: c.status}, "active"); got != c.want {
			t.Errorf("R143 canApply(%s -> active) = %v, mong %v", c.status, got, c.want)
		}
	}
}

func batchReq(t *testing.T, action string) *http.Request {
	t.Helper()
	body := `{"action":"` + action + `","vcIds":["urn:uuid:aaaaaaaa"],"reason":"ly do","txHash":"0x` + strings.Repeat("ab", 32) + `"}`
	return httptest.NewRequest("POST", "/api/x", strings.NewReader(body))
}

// callNoStore gọi handler; nếu handler đi quá bước hình dạng và chạm Store (nil) thì panic: coi là lỗi test có thông điệp rõ.
func callNoStore(t *testing.T, h httpx.Handler, r *http.Request) (err error) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("handler đã đi qua bước kiểm hình dạng và chạm CSDL (panic %v); mong bị từ chối ở bước hình dạng", p)
		}
	}()
	return h(httptest.NewRecorder(), r)
}

func TestR143BatchActionMessages(t *testing.T) {
	a, _ := newChainAPI(t, nil)
	// Admin: action lạ ⇒ thông điệp MỚI nêu cả reinstate.
	mustErr(t, callNoStore(t, a.AdminBatch, batchReq(t, "xoa")), 400, "action: phải là suspend, revoke hoặc reinstate")
	// Issuer cha: KHÔNG nhận reinstate ⇒ thông điệp CŨ, ở bước hình dạng (trước mọi truy vấn).
	err := callNoStore(t, a.ParentBatch, batchReq(t, "reinstate"))
	mustErr(t, err, 400, "action: phải là suspend hoặc revoke")
	if strings.Contains(err.(*httpx.Error).Message, "reinstate") {
		t.Fatalf("R143 tuyến issuer cha không được nhắc reinstate: %q", err.(*httpx.Error).Message)
	}
}
