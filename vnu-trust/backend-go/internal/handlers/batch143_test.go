package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Vong 143 (B3) "Kich hoat lai nhieu van bang", cap nhat theo v3 (status_list::*_many, reasonCode).
// Doi ky vong: (1) batchChangedIndices/StatusChangedEvent chuyen sang chain.StatusChangedEvent, duoc kiem
// bang giao dich THAT o chain/v3_fixture_test.go (TestV3EventsFromRealTransactions) nen o day chi con
// luat bo qua vcCanApply (offline) va thong diep hinh dang; (2) than co `reasonCode` thay `reason`.

func TestR143CanApplyReinstate(t *testing.T) {
	// status_list: kich hoat lai chi ap len van bang DANG tam ngung va chua thu hoi.
	cases := []struct {
		status string
		want   bool
	}{{"suspended", true}, {"active", false}, {"revoked", false}}
	for _, c := range cases {
		if got := vcCanApply(&db.Credential{Status: c.status}, "active"); got != c.want {
			t.Errorf("R143 vcCanApply(%s -> active) = %v, mong %v", c.status, got, c.want)
		}
	}
}

func batchReq(t *testing.T, action string) *http.Request {
	t.Helper()
	body := `{"action":"` + action + `","vcIds":["urn:uuid:aaaaaaaa"],"reasonCode":1,"txHash":"0x` + strings.Repeat("ab", 32) + `"}`
	return httptest.NewRequest("POST", "/api/x", strings.NewReader(body))
}

// callNoStore goi handler; neu handler di qua buoc hinh dang va cham Store (nil) thi panic: coi la loi test co thong diep ro.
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
	// Admin: action la => thong diep neu ca reinstate.
	mustErr(t, callNoStore(t, a.AdminBatch, batchReq(t, "xoa")), 400, "action: phải là suspend, revoke hoặc reinstate")
	// Issuer cha: KHONG nhan reinstate => thong diep CU, o buoc hinh dang (truoc moi truy van).
	err := callNoStore(t, a.ParentBatch, batchReq(t, "reinstate"))
	mustErr(t, err, 400, "action: phải là suspend hoặc revoke")
	if strings.Contains(err.(*httpx.Error).Message, "reinstate") {
		t.Fatalf("R143 tuyến issuer cha không được nhắc reinstate: %q", err.(*httpx.Error).Message)
	}
}

// v3: than {action, vcIds, reasonCode, txHash}; `reason` chu => 400 truong la; reasonCode sai => 400; vcIds 1..1024.
func TestVCManyBodyShape(t *testing.T) {
	a, _ := newChainAPI(t, nil)
	tx := `"0x` + strings.Repeat("ab", 32) + `"`
	post := func(body string) error {
		return callNoStore(t, a.AdminBatch, httptest.NewRequest("POST", "/api/x", strings.NewReader(body)))
	}
	id := `"urn:uuid:aaaaaaaa"`
	mustErr(t, post(`{"action":"revoke","vcIds":[`+id+`],"reason":"abc","txHash":`+tx+`}`), 400, `unknown field "reason"`)
	mustErr(t, post(`{"action":"revoke","vcIds":[`+id+`],"txHash":`+tx+`}`), 400, "Thiếu reasonCode")
	mustErr(t, post(`{"action":"revoke","vcIds":[`+id+`],"reasonCode":9,"txHash":`+tx+`}`), 400, "reasonCode: phải là số nguyên trong khoảng 0..8")
	mustErr(t, post(`{"action":"revoke","vcIds":[],"reasonCode":1,"txHash":`+tx+`}`), 400, "vcIds: cần 1..1024 văn bằng")
	ids := make([]string, 1025)
	for i := range ids {
		ids[i] = `"urn:uuid:` + strings.Repeat("a", 8) + `"`
	}
	mustErr(t, post(`{"action":"revoke","vcIds":[`+strings.Join(ids, ",")+`],"reasonCode":1,"txHash":`+tx+`}`), 400, "vcIds: cần 1..1024 văn bằng")
	mustErr(t, post(`{"action":"revoke","vcIds":["ngan"],"reasonCode":1,"txHash":`+tx+`}`), 400, "vcIds: mỗi mã phải dài 8..200 ký tự")
	mustErr(t, post(`{"action":"revoke","vcIds":[`+id+`],"reasonCode":1,"txHash":"0x12"}`), 400, "txHash")
}
