package chain

import (
	"strconv"
	"strings"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Đọc sự kiện của giao dịch theo JSON thật của fullnode (tests/fixtures/v3-chain/tx-*.json):
// u64 là chuỗi thập phân, u8 là số, vector<u64> là mảng chuỗi, địa chỉ có thể bị bỏ số 0 đầu
// (chuẩn hoá về 64 hex), vector<u8> (gốc Merkle) là chuỗi hex.
//
// Các hàm đọc trả (nil, nil) khi tx == nil (VERIFY_ONCHAIN=false: không có giao dịch nào được đọc);
// thiếu sự kiện hoặc sai trường là lỗi 400 vì giao dịch đã qua kiểm hàm mà lại không có hệ quả
// mong đợi thì không được ghi chỉ mục.

// evReader gom lỗi của một sự kiện: trường đầu tiên sai thì các trường sau trả giá trị zero.
type evReader struct {
	name string
	d    map[string]any
	err  error
}

func (r *evReader) fail(k string) {
	if r.err == nil {
		r.err = httpx.BadRequest("Sự kiện %s thiếu hoặc sai trường %s", r.name, k)
	}
}

func (r *evReader) addr(k string) string {
	s, ok := r.d[k].(string)
	if !ok {
		r.fail(k)
		return ""
	}
	a, err := NormalizeAddress(s)
	if err != nil {
		r.fail(k)
		return ""
	}
	return a
}

func (r *evReader) hex(k string) string {
	s, ok := r.d[k].(string)
	if !ok {
		r.fail(k)
		return ""
	}
	return strings.ToLower(s)
}

// int đọc u64 (chuỗi thập phân) hoặc u8 (số JSON).
func (r *evReader) int(k string) int64 {
	switch v := r.d[k].(type) {
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		if err == nil {
			return n
		}
	case float64:
		return int64(v)
	}
	r.fail(k)
	return 0
}

func (r *evReader) u64s(k string) []int64 {
	arr, ok := r.d[k].([]any)
	if !ok {
		r.fail(k)
		return nil
	}
	out := make([]int64, 0, len(arr))
	for _, v := range arr {
		s, ok := v.(string)
		if !ok {
			r.fail(k)
			return nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			r.fail(k)
			return nil
		}
		out = append(out, n)
	}
	return out
}

func (c *Client) eventReader(tx *Transaction, module, name string) (*evReader, error) {
	d := FindEvent(tx, c.Module(module)+"::"+name)
	if d == nil {
		return nil, httpx.BadRequest("Giao dịch không phát sự kiện %s", name)
	}
	return &evReader{name: name, d: d}, nil
}

// BatchAnchoredEvent là vc_anchor::VCBatchAnchoredEvent (cả anchor_batch lẫn reissue đều phát).
type BatchAnchoredEvent struct {
	Root, Issuer         string
	VCType, Start, Count int64
}

func (c *Client) BatchAnchoredEvent(tx *Transaction) (*BatchAnchoredEvent, error) {
	if tx == nil {
		return nil, nil
	}
	r, err := c.eventReader(tx, "vc_anchor", "VCBatchAnchoredEvent")
	if err != nil {
		return nil, err
	}
	e := &BatchAnchoredEvent{Root: r.hex("root"), Issuer: r.addr("issuer"),
		VCType: r.int("vc_type"), Start: r.int("start"), Count: r.int("count")}
	return e, r.err
}

// Check đối chiếu sự kiện neo với bản ghi đang đăng ký: đúng gốc, đơn vị, loại, dải [start, start+count).
func (e *BatchAnchoredEvent) Check(root, issuer string, vcType, start, count int64) error {
	iss, err := NormalizeAddress(issuer)
	if err != nil {
		return err
	}
	if e.Root != strings.ToLower(root) || e.Issuer != iss || e.VCType != vcType || e.Start != start || e.Count != count {
		return httpx.BadRequest("Sự kiện neo trên chuỗi không khớp gốc, loại, chỉ số bắt đầu hoặc số lượng đang đăng ký")
	}
	return nil
}

// StatusChangedEvent là status_list::StatusChangedEvent: Changed là các chỉ số THỰC SỰ đổi
// (mục không áp được bị bỏ qua, không còn trường skipped).
type StatusChangedEvent struct {
	Issuer, By string
	Action     int
	Changed    []int64
	ReasonCode int
}

func (c *Client) StatusChangedEvent(tx *Transaction) (*StatusChangedEvent, error) {
	if tx == nil {
		return nil, nil
	}
	r, err := c.eventReader(tx, "status_list", "StatusChangedEvent")
	if err != nil {
		return nil, err
	}
	e := &StatusChangedEvent{Issuer: r.addr("issuer"), By: r.addr("by"), Action: int(r.int("action")),
		Changed: r.u64s("changed"), ReasonCode: int(r.int("reason_code"))}
	return e, r.err
}

// RootRevokedEvent là vc_anchor::RootRevokedEvent (thu hồi cả lô: mang dải, không mang danh sách).
type RootRevokedEvent struct {
	Root, Issuer, By string
	Start, Count     int64
	ReasonCode       int
}

func (c *Client) RootRevokedEvent(tx *Transaction) (*RootRevokedEvent, error) {
	if tx == nil {
		return nil, nil
	}
	r, err := c.eventReader(tx, "vc_anchor", "RootRevokedEvent")
	if err != nil {
		return nil, err
	}
	e := &RootRevokedEvent{Root: r.hex("root"), Issuer: r.addr("issuer"), By: r.addr("by"),
		Start: r.int("start"), Count: r.int("count"), ReasonCode: int(r.int("reason_code"))}
	return e, r.err
}

// StatusRangeRevokedEvent là status_list::StatusRangeRevokedEvent, phát cùng RootRevokedEvent.
type StatusRangeRevokedEvent struct {
	Issuer, By                 string
	Start, Count, ChangedCount int64
	ReasonCode                 int
}

func (c *Client) StatusRangeRevokedEvent(tx *Transaction) (*StatusRangeRevokedEvent, error) {
	if tx == nil {
		return nil, nil
	}
	r, err := c.eventReader(tx, "status_list", "StatusRangeRevokedEvent")
	if err != nil {
		return nil, err
	}
	e := &StatusRangeRevokedEvent{Issuer: r.addr("issuer"), By: r.addr("by"), Start: r.int("start"),
		Count: r.int("count"), ChangedCount: r.int("changed_count"), ReasonCode: int(r.int("reason_code"))}
	return e, r.err
}

// AdminStatusChangedEvent là authority::AdminStatusChangedEvent (tạm ngưng / kích hoạt lại / thu hồi
// quản trị viên). Status theo tên: active | revoked | suspended.
type AdminStatusChangedEvent struct {
	Admin, By  string
	Status     string
	ReasonCode int
}

func (c *Client) AdminStatusChangedEvent(tx *Transaction) (*AdminStatusChangedEvent, error) {
	if tx == nil {
		return nil, nil
	}
	r, err := c.eventReader(tx, "authority", "AdminStatusChangedEvent")
	if err != nil {
		return nil, err
	}
	e := &AdminStatusChangedEvent{Admin: r.addr("admin"), By: r.addr("by"),
		Status: roleStatusName(int(r.int("new_status"))), ReasonCode: int(r.int("reason_code"))}
	return e, r.err
}
