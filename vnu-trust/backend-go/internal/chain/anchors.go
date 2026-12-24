package chain

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/vnu-trust/backend-go/internal/httpx"
)

// Đọc lịch sử neo lô của một tài khoản, cho phần dò lô lạ (handlers/chainwatch.go): lô neo thẳng lên chuỗi không qua
// dịch vụ nên chỉ tìm được giao dịch từ chính tài khoản đơn vị cấp.

const msgHistoryUnreadable = "Không đọc được lịch sử giao dịch trên chuỗi, thử lại sau"

// AnchorRecord là một VCBatchAnchoredEvent kèm thời điểm neo (giây Unix; 0 nếu sự kiện không ghi).
type AnchorRecord struct {
	BatchAnchoredEvent
	At int64
}

// BatchAnchoredEvents trả MỌI sự kiện neo lô của gói đang cấu hình trong một giao dịch (FindEvent chỉ lấy cái đầu).
func (c *Client) BatchAnchoredEvents(tx *Transaction) ([]AnchorRecord, error) {
	if tx == nil {
		return nil, nil
	}
	const name = "VCBatchAnchoredEvent"
	want := NormalizeMoveID(c.Module("vc_anchor") + "::" + name)
	var out []AnchorRecord
	for _, ev := range tx.Events {
		if NormalizeMoveID(ev.Type) != want {
			continue
		}
		r := &evReader{name: name, d: ev.Data}
		rec := AnchorRecord{BatchAnchoredEvent: BatchAnchoredEvent{Root: r.hex("root"), Issuer: r.addr("issuer"),
			VCType: r.int("vc_type"), Start: r.int("start"), Count: r.int("count")}}
		if r.err != nil {
			return nil, r.err
		}
		if s, ok := ev.Data["at"].(string); ok {
			rec.At = atoi64(s)
		}
		out = append(out, rec)
	}
	return out, nil
}

// AccountSequence trả sequence_number của tài khoản (số giao dịch đã gửi).
func (c *Client) AccountSequence(ctx context.Context, address string) (int64, error) {
	addr, err := NormalizeAddress(address)
	if err != nil {
		return 0, err
	}
	raw, err := c.rpc(ctx, http.MethodGet, "/accounts/"+addr, nil)
	if err != nil {
		return 0, err
	}
	var a struct {
		SequenceNumber string `json:"sequence_number"`
	}
	if json.Unmarshal(raw, &a) != nil {
		return 0, httpx.Upstream("%s", msgHistoryUnreadable)
	}
	n, err := strconv.ParseInt(a.SequenceNumber, 10, 64)
	if err != nil {
		return 0, httpx.Upstream("%s", msgHistoryUnreadable)
	}
	return n, nil
}

// AccountTransactions trả tối đa limit giao dịch của tài khoản từ sequence_number start, tăng dần.
func (c *Client) AccountTransactions(ctx context.Context, address string, start int64, limit int) ([]Transaction, error) {
	addr, err := NormalizeAddress(address)
	if err != nil {
		return nil, err
	}
	raw, err := c.rpc(ctx, http.MethodGet, "/accounts/"+addr+"/transactions?start="+
		strconv.FormatInt(start, 10)+"&limit="+strconv.Itoa(limit), nil)
	if err != nil {
		return nil, err
	}
	var out []Transaction
	if json.Unmarshal(raw, &out) != nil {
		return nil, httpx.Upstream("%s", msgHistoryUnreadable)
	}
	return out, nil
}
