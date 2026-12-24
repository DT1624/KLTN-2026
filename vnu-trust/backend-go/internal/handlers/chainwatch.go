package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

// Tự phát hiện lô lạ: khoá đơn vị cấp bị lộ thì kẻ gian neo lô thẳng lên chuỗi, không qua dịch vụ. Đối soát
// (AdminReconcile) chỉ đi từ CSDL ra chuỗi nên không thấy. Ở đây đi ngược: chỉ số đã dùng trên chuỗi (next_index)
// mà không lô nào trong chỉ mục phủ tới là dải lạ. Đây là phát hiện, không ngăn chặn.

const (
	chainScanTimeout  = 5 * time.Minute
	chainScanPause    = 100 * time.Millisecond // giãn nhịp giữa các lời gọi, tránh 429 của nút công khai
	chainHistoryPage  = 25
	chainHistoryPages = 8 // trần số trang lịch sử mỗi đơn vị mỗi lượt; quá thì để trống gốc và giao dịch
	indexedRootsLimit = 500
)

// indexRange là dải chỉ số [start, end).
type indexRange struct{ start, end int64 }

// uncoveredRanges trả các khoảng trong [0, next) không lô nào phủ. Lô chồng nhau hay vượt next vẫn tính đúng.
func uncoveredRanges(batches []services.BatchRange, next int64) []indexRange {
	sorted := slices.Clone(batches)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Start < sorted[j].Start })
	var out []indexRange
	var covered int64 // mọi chỉ số < covered đã xét
	for _, b := range sorted {
		if b.Start >= next {
			break
		}
		if b.Start > covered {
			out = append(out, indexRange{covered, b.Start})
		}
		covered = max(covered, b.Start+b.Count)
	}
	if covered < next {
		out = append(out, indexRange{covered, next})
	}
	return out
}

// subtractRange bỏ [start, end) khỏi các khoảng.
func subtractRange(ranges []indexRange, start, end int64) []indexRange {
	var out []indexRange
	for _, r := range ranges {
		if end <= r.start || start >= r.end {
			out = append(out, r)
			continue
		}
		if r.start < start {
			out = append(out, indexRange{r.start, start})
		}
		if end < r.end {
			out = append(out, indexRange{end, r.end})
		}
	}
	return out
}

// insideRanges: [start, end) nằm trọn trong một khoảng.
func insideRanges(ranges []indexRange, start, end int64) bool {
	return slices.ContainsFunc(ranges, func(r indexRange) bool { return start >= r.start && end <= r.end })
}

func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(chainScanPause):
		return nil
	}
}

func (a *API) watchContract() string {
	if c, err := chain.NormalizeAddress(a.Cfg.ContractAddress); err == nil {
		return c
	}
	return a.Cfg.ContractAddress
}

func (a *API) chainWatchOff() bool {
	return !a.Cfg.VerifyOnChain || a.Cfg.ChainWatchIntervalSec <= 0
}

// RunChainWatch quét ngay khi khởi động rồi theo chu kỳ, tới khi ctx huỷ. Lỗi chỉ ghi log.
func (a *API) RunChainWatch(ctx context.Context) {
	if a.chainWatchOff() {
		return
	}
	scan := func() {
		defer func() {
			if p := recover(); p != nil {
				slog.Error("quét lô lạ bị sập", "panic", p)
			}
		}()
		sctx, cancel := context.WithTimeout(ctx, chainScanTimeout)
		defer cancel()
		if err := a.ScanChainAlerts(sctx); err != nil && ctx.Err() == nil {
			slog.Warn("quét lô lạ không thành công", "err", err)
		}
	}
	scan()
	t := time.NewTicker(time.Duration(a.Cfg.ChainWatchIntervalSec) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			scan()
		}
	}
}

// ScanChainAlerts chạy một lượt quét. Bất kỳ lời gọi nào lỗi thì cả lượt thất bại: giữ nguyên cảnh báo và
// batch_count cũ, chỉ ghi ok=false — không bao giờ kết luận "không có gì" từ dữ liệu thiếu.
func (a *API) ScanChainAlerts(ctx context.Context) error {
	contract := a.watchContract()
	err := a.scanChain(ctx, contract)
	if err != nil {
		// Ngữ cảnh riêng: lượt hỏng vì hết giờ vẫn phải ghi được là hỏng.
		wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if werr := a.Store.TouchChainWatch(wctx, contract, false); werr != nil {
			slog.Warn("không ghi được kết quả quét lô lạ", "err", werr)
		}
	}
	return err
}

func (a *API) scanChain(ctx context.Context, contract string) error {
	ov, err := a.Chain.GetOverview(ctx)
	if err != nil {
		return err
	}
	alerts, err := a.Store.ChainAlerts(ctx, contract)
	if err != nil {
		return err
	}
	watch, err := a.Store.ChainWatch(ctx, contract)
	if err != nil {
		return err
	}
	hasOpen := slices.ContainsFunc(alerts, func(x services.ChainAlert) bool { return x.State == services.AlertOpen })
	// Không có lô mới và không còn cảnh báo mở: một lời gọi là đủ.
	if watch != nil && watch.BatchCount == ov.BatchCount && !hasOpen {
		return a.Store.TouchChainWatch(ctx, contract, true)
	}

	snap, err := a.snapshot(ctx, rosterAdminMaxAge)
	if err != nil {
		return err
	}
	batches, err := a.Store.BatchRanges(ctx)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, e := range snap.Admins {
		seen[e.Address] = true
	}
	for _, e := range snap.Issuers {
		seen[e.Address] = true
	}
	for _, b := range batches {
		seen[b.Issuer] = true
	}
	// Địa chỉ đã có cảnh báo luôn được quét lại, để không chuyển nhầm cảnh báo sang indexed.
	byAlert := map[string][]services.ChainAlert{}
	for _, x := range alerts {
		seen[x.IssuerAddress] = true
		byAlert[x.IssuerAddress] = append(byAlert[x.IssuerAddress], x)
	}
	addrs := make([]string, 0, len(seen))
	for addr := range seen {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)

	next := make(map[string]int64, len(addrs))
	for _, addr := range addrs {
		if err := pause(ctx); err != nil {
			return err
		}
		n, err := a.Chain.GetNextIndex(ctx, addr)
		if err != nil {
			return err
		}
		next[addr] = n
	}
	// Đọc chỉ mục lại SAU chuỗi: lô được đăng ký trong lúc quét không bị tính là trống.
	batches, err = a.Store.BatchRanges(ctx)
	if err != nil {
		return err
	}
	byBatch := map[string][]services.BatchRange{}
	for _, b := range batches {
		byBatch[b.Issuer] = append(byBatch[b.Issuer], b)
	}

	var upserts []services.ChainAlert
	var indexed []int64
	for _, addr := range addrs {
		found, err := a.gapAlerts(ctx, addr, uncoveredRanges(byBatch[addr], next[addr]), byAlert[addr])
		if err != nil {
			return err
		}
		starts := map[int64]bool{}
		for _, x := range found {
			starts[x.Start] = true
		}
		for _, x := range byAlert[addr] {
			if x.State != services.AlertIndexed && !starts[x.Start] {
				indexed = append(indexed, x.ID)
			}
		}
		upserts = append(upserts, found...)
	}
	if err := a.markRevoked(ctx, upserts); err != nil {
		return err
	}
	return a.Store.SaveChainScan(ctx, contract, ov.BatchCount, upserts, indexed)
}

// gapAlerts dựng các cảnh báo phủ đúng những khoảng trống của một đơn vị: dùng lại hàng đã có gốc, tìm giao dịch cho
// phần còn thiếu (một khoảng nhiều lô thì tách theo sự kiện), phần không tìm được để trống gốc.
func (a *API) gapAlerts(ctx context.Context, addr string, gaps []indexRange, old []services.ChainAlert) ([]services.ChainAlert, error) {
	var out []services.ChainAlert
	remaining := gaps
	for _, x := range old {
		if x.Root != nil && insideRanges(gaps, x.Start, x.Start+x.Count) {
			if x.State == services.AlertIndexed {
				x.State = services.AlertOpen
			}
			out = append(out, x)
			remaining = subtractRange(remaining, x.Start, x.Start+x.Count)
		}
	}
	if len(remaining) == 0 {
		return out, nil
	}

	seq, err := a.Chain.AccountSequence(ctx, addr)
	if err != nil {
		return nil, err
	}
	for page, end := 0, seq; page < chainHistoryPages && end > 0 && len(remaining) > 0; page++ {
		if err := pause(ctx); err != nil {
			return nil, err
		}
		start := max(end-chainHistoryPage, 0)
		txs, err := a.Chain.AccountTransactions(ctx, addr, start, int(end-start))
		if err != nil {
			return nil, err
		}
		for i := range txs {
			if !txs[i].Success {
				continue
			}
			records, err := a.Chain.BatchAnchoredEvents(&txs[i])
			if err != nil {
				return nil, err
			}
			for _, rec := range records {
				if rec.Issuer != addr || rec.Count < 1 || !insideRanges(remaining, rec.Start, rec.Start+rec.Count) {
					continue
				}
				root, hash := rec.Root, txs[i].Hash
				x := services.ChainAlert{IssuerAddress: addr, Start: rec.Start, Count: rec.Count,
					Root: &root, TxHash: &hash, State: services.AlertOpen}
				if rec.At > 0 {
					at := time.Unix(rec.At, 0).UTC()
					x.AnchoredAt = &at
				}
				out = append(out, x)
				remaining = subtractRange(remaining, rec.Start, rec.Start+rec.Count)
			}
		}
		end = start
	}

	// Cắt phần còn lại theo biên của hàng cũ để mỗi hàng giữ được first_seen của mình.
	for _, x := range old {
		if x.State == services.AlertIndexed {
			continue
		}
		for _, cut := range []int64{x.Start, x.Start + x.Count} {
			var split []indexRange
			for _, r := range remaining {
				if cut > r.start && cut < r.end {
					split = append(split, indexRange{r.start, cut}, indexRange{cut, r.end})
				} else {
					split = append(split, r)
				}
			}
			remaining = split
		}
	}
	for _, r := range remaining {
		out = append(out, services.ChainAlert{IssuerAddress: addr, Start: r.start, Count: r.end - r.start,
			State: services.AlertOpen})
	}
	return out, nil
}

// markRevoked chuyển cảnh báo sang revoked khi gốc của nó đã bị thu hồi trên chuỗi (một lời gọi mỗi 64 gốc).
func (a *API) markRevoked(ctx context.Context, alerts []services.ChainAlert) error {
	var roots []string
	var at []int
	for i, x := range alerts {
		if x.State == services.AlertOpen && x.Root != nil {
			roots = append(roots, *x.Root)
			at = append(at, i)
		}
	}
	if len(roots) == 0 {
		return nil
	}
	statuses, err := a.Chain.GetBatchStatuses(ctx, roots)
	if err != nil {
		return err
	}
	for k, b := range statuses {
		if b.Exists && b.Revoked {
			alerts[at[k]].State = services.AlertRevoked
		}
	}
	return nil
}

// chainAlertView đọc trạng thái quét và cảnh báo hiển thị được từ CSDL (không gọi chuỗi). issuer "" = mọi đơn vị.
// status: ok | never_scanned | stale | failed | offline (tắt quét) | unavailable (thiếu bảng).
func (a *API) chainAlertView(ctx context.Context, issuer string) (map[string]any, []services.ChainAlert, error) {
	out := map[string]any{"status": "offline", "scannedAt": nil}
	items := []services.ChainAlert{}
	if a.chainWatchOff() {
		return out, items, nil
	}
	contract := a.watchContract()
	watch, err := a.Store.ChainWatch(ctx, contract)
	if err == nil {
		items, err = a.Store.VisibleChainAlerts(ctx, contract, issuer, a.Cfg.ChainWatchGraceSec)
	}
	if services.IsUndefinedTable(err) {
		out["status"] = "unavailable"
		return out, []services.ChainAlert{}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	switch {
	case watch == nil:
		out["status"] = "never_scanned"
	case !watch.OK:
		out["status"] = "failed"
	case time.Since(watch.ScannedAt) > 3*time.Duration(a.Cfg.ChainWatchIntervalSec)*time.Second:
		out["status"] = "stale"
	default:
		out["status"] = "ok"
	}
	if watch != nil {
		out["scannedAt"] = watch.ScannedAt.UTC()
	}
	return out, items, nil
}

// noParams từ chối mọi tham số truy vấn.
func noParams(r *http.Request) error {
	for k := range r.URL.Query() {
		return httpx.BadRequest("Tham số không được nhận: %s", k)
	}
	return nil
}

// AdminChainAlerts: GET /api/admin/chain-alerts.
func (a *API) AdminChainAlerts(w http.ResponseWriter, r *http.Request) error {
	if err := noParams(r); err != nil {
		return err
	}
	out, items, err := a.chainAlertView(r.Context(), "")
	if err != nil {
		return err
	}
	addrs := make([]string, len(items))
	for i, x := range items {
		addrs[i] = x.IssuerAddress
	}
	labels, err := a.Store.LabelsByAddresses(r.Context(), addrs)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].IssuerLabel = labels[items[i].IssuerAddress].Label
	}
	out["items"] = items
	httpx.OK(w, http.StatusOK, out)
	return nil
}

// IssuerChainAlerts: GET /api/issuer/chain-alerts. Chỉ hàng của chính địa chỉ trong phiên; indexedRoots để trình
// duyệt so với két (lô cấp qua giao diện bằng khoá bị lộ có đủ trong CSDL nên phần quét không thấy).
func (a *API) IssuerChainAlerts(w http.ResponseWriter, r *http.Request) error {
	if err := noParams(r); err != nil {
		return err
	}
	address := middleware.ClaimsFrom(r.Context()).Address
	out, items, err := a.chainAlertView(r.Context(), address)
	if err != nil {
		return err
	}
	roots, err := a.Store.IndexedRoots(r.Context(), address, indexedRootsLimit)
	if err != nil {
		return err
	}
	out["items"] = items
	out["indexedRoots"] = roots
	httpx.OK(w, http.StatusOK, out)
	return nil
}
