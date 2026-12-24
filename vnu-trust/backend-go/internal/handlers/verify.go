package handlers

import (
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/dataintegrity"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/disclosure"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/merkle"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
	// Advisory: bước CẢNH BÁO — hiện cho người xác minh nhưng không quyết định
	// overallValid. Hiện chỉ có bước 6 (quyết định 13/11/2026, C2) — giống bản TS.
	Advisory bool `json:"advisory"`
}

func newCheck(name string, passed bool, detail string) Check {
	return Check{Name: name, Passed: passed, Detail: detail}
}

type CredSummary struct {
	VCID      string `json:"vcId"`
	Status    string `json:"status"`
	IssuerDID string `json:"issuerDid"`
	TypeLabel string `json:"typeLabel"`
	// ReplacedBy (C3): vc_id của văn bằng thay thế. Gói v2: chuỗi không lưu liên kết cũ → mới,
	// nên chỉ báo khi chuỗi xác nhận văn bằng này ĐÃ bị thu hồi (status "revoked") và chỉ mục
	// ghi bản thay thế; ngược lại null.
	ReplacedBy *string `json:"replacedBy"`
	// Held: lô của văn bằng đang bị tạm giữ gốc (root_hold) — Status là "suspended" dù bit của chỉ số chưa bật.
	Held bool `json:"held"`
}

type Report struct {
	VPID         string        `json:"vpId"`
	HolderDID    string        `json:"holderDid"`
	OverallValid bool          `json:"overallValid"`
	Checks       []Check       `json:"checks"`
	Credentials  []CredSummary `json:"credentials"`
	VerifiedAt   time.Time     `json:"verifiedAt"`
}

func (a *API) OpenShare(w http.ResponseWriter, r *http.Request) error {
	token := r.PathValue("token")
	st, blob, err := a.Store.OpenShareToken(r.Context(), token)
	if err != nil {
		return err
	}
	// GĐ4: máy chủ không biết bản mã chứa VC nào nên không còn trả vcIds.
	httpx.OK(w, http.StatusOK, map[string]any{
		"vpId": st.VPID, "holderDid": st.HolderDID, "blob": blob,
		"expiresAt": st.ExpiresAt, "viewCount": st.ViewCount,
	})
	return nil
}

// issuerRead đảm bảo khoá của một issuer chỉ đọc MỘT lần (CSDL, và lịch sử khoá trên chuỗi nếu đã
// đổi khoá) dù nhiều VC cùng issuer.
type issuerRead struct {
	once    sync.Once
	ent     *db.Entity
	history []chain.KeyPeriod
	current string // khoá xác thực hiện hành, xem issuerKeyHistory
	histErr error
	err     error
}

// credentialStatusEntries: `credentialStatus` của VC — một mục (đối tượng) hoặc một mảng.
func credentialStatusEntries(doc map[string]any) []any {
	switch cs := doc["credentialStatus"].(type) {
	case []any:
		return cs
	case map[string]any:
		return []any{cs}
	}
	return nil
}

// sameMillis: validUntil (chuỗi thời điểm) trùng hạn đã ghi theo MILI GIÂY, như
// new Date(s).getTime() === expires.getTime() bên TypeScript. Chuỗi không phân tích được → false.
func sameMillis(s string, expires time.Time) bool {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04Z07:00"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UnixMilli() == expires.UnixMilli()
		}
	}
	return false
}

// bindingProblem (M-3): nội dung văn bằng phải nhất quán với hàng CSDL đã được chuỗi neo. Trả lý
// do đầu tiên không đạt, "" nếu đạt. Thứ tự: issuer → người nhận → credentialStatus (đủ hai mục
// đích, đúng URL danh sách của issuer) → chữ ký issuer → hạn. issuerKeys: các khoá được tính là của
// đơn vị lúc neo (issuerKeysAt), thường chỉ một. Giống bindingProblem trong vp.service.ts.
//
// GĐ4 (D4): máy chủ không còn lưu người nhận nên subject.id so với DID của NGƯỜI TRÌNH BÀY
// (presentations.holder_did) chứ không phải hàng CSDL; thêm: subject.id != issuer (không tự cấp).
func bindingProblem(doc map[string]any, vc *db.Credential, issuerKeys []string, holderDID string) string {
	var issID any
	switch t := doc["issuer"].(type) {
	case string:
		issID = t
	case map[string]any:
		issID = t["id"]
	}
	if s, ok := issID.(string); !ok || s != vc.IssuerDID {
		return "issuer trong văn bằng không khớp đơn vị cấp đã ghi"
	}

	var subjID any
	if subj, ok := doc["credentialSubject"].(map[string]any); ok {
		subjID = subj["id"]
	}
	if s, ok := subjID.(string); !ok || s != holderDID {
		return "credentialSubject.id không khớp người nhận đã ghi"
	} else if s == vc.IssuerDID {
		return "credentialSubject.id trùng đơn vị cấp (tự cấp)"
	}

	entries := credentialStatusEntries(doc)
	for _, purpose := range []string{"revocation", "suspension"} {
		suffix := "/status/" + vc.IssuerAddress + "/" + purpose
		found := false
		for _, e := range entries {
			m, ok := e.(map[string]any)
			if !ok {
				continue
			}
			if p, _ := m["statusPurpose"].(string); p != purpose {
				continue
			}
			found = true
			if url, ok := m["statusListCredential"].(string); !ok || !strings.HasSuffix(url, suffix) {
				return "statusListCredential của mục " + purpose + " không trỏ tới danh sách của đơn vị cấp"
			}
		}
		if !found {
			return "thiếu mục credentialStatus " + purpose
		}
	}

	// Chữ ký issuer phủ bản VC KHÔNG có các mục thuộc tính đi kèm (checkDisclosures kiểm riêng); chữ ký tách rời thì
	// trên bản không có cả `proof`.
	proof, _ := doc["proof"].(map[string]any)
	if proof != nil {
		if claimed, has := proof["proofValue"]; has {
			if s, isStr := claimed.(string); !isStr || s != vc.ProofValue {
				return "proof.proofValue không khớp chữ ký đã ghi"
			}
		}
	}
	if len(issuerKeys) == 0 {
		return "không tìm thấy khoá công khai của đơn vị cấp"
	}
	sigProblem := ""
	for _, key := range issuerKeys {
		if sigProblem = issuerSigProblem(doc, proof, vc, key); sigProblem == "" {
			break
		}
	}
	if sigProblem != "" {
		return sigProblem
	}

	_, hasUntil := doc["validUntil"]
	if vc.ExpiresAt == nil {
		if hasUntil {
			return "văn bằng có validUntil nhưng bản ghi không có hạn"
		}
	} else if s, ok := doc["validUntil"].(string); !ok || !sameMillis(s, *vc.ExpiresAt) {
		return "validUntil không khớp hạn đã ghi"
	}
	return ""
}

// issuerSigProblem: chữ ký đơn vị cấp trên văn bằng với đúng khoá này; "" = đúng.
func issuerSigProblem(doc, proof map[string]any, vc *db.Credential, key string) string {
	// Có proof dạng Data Integrity thì BẮT BUỘC đi đường này, không rơi về đường cũ.
	if proof != nil && proof["type"] == dataintegrity.ProofType {
		pub, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(key), "0x"))
		if err != nil {
			return "khoá công khai của đơn vị cấp không hợp lệ"
		}
		if err := dataintegrity.Verify(disclosure.Strip(doc), pub, "assertionMethod", vc.IssuerDID); err != nil {
			return "chữ ký Data Integrity của đơn vị cấp không hợp lệ: " + err.Error()
		}
		return ""
	}
	if !auth.VerifySignature(key, auth.CanonicalJSON(disclosure.Content(doc)), vc.ProofValue) {
		return "chữ ký của đơn vị cấp không khớp nội dung văn bằng"
	}
	return ""
}

// checkDisclosures kiểm các mục thuộc tính (tiết lộ chọn lọc) của MỌI văn bằng trong bản trình bày; has = false khi không
// văn bằng nào dùng dạng này. Báo cáo được lưu lại nên detail chỉ nêu vị trí và lý do, không nêu tên, giá trị hay số
// thuộc tính bị giấu.
func checkDisclosures(vpDoc map[string]any) (c Check, has bool) {
	list, _ := vpDoc["verifiableCredential"].([]any)
	n, ok := 0, 0
	bad := ""
	for i, v := range list {
		doc, _ := v.(map[string]any)
		r := disclosure.Check(doc)
		if !r.Selective && r.Problem == "" {
			continue
		}
		n++
		if r.Problem == "" {
			ok++
		} else {
			bad += " Văn bằng thứ " + strconv.Itoa(i+1) + ": " + r.Problem
		}
	}
	return newCheck("Thuộc tính được tiết lộ khớp văn bằng", ok == n,
		strconv.Itoa(ok)+"/"+strconv.Itoa(n)+" văn bằng có thuộc tính khớp băm đã ký."+bad), n > 0
}

// parseVCTime đọc ngày RFC 3339 (có hoặc không phần giây lẻ) hoặc ngày thuần YYYY-MM-DD, như
// Date.parse của trình duyệt đủ dùng cho văn bằng.
func parseVCTime(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// timeProblem: kiểm thời hạn trên CHÍNH bản văn bằng người xác minh nhận được, đúng ngữ nghĩa
// frontend/src/lib/verify.ts: validFrom phải đọc được và <= now; nếu có validUntil (kể cả null)
// thì phải đọc được và now < validUntil. "" = đạt; "expired" (hết hạn hoặc validUntil sai, ưu
// tiên như giao diện) | "not-yet-valid" (chưa tới ngày hoặc thiếu/sai validFrom).
func timeProblem(doc map[string]any, now time.Time) string {
	if until, has := doc["validUntil"]; has {
		if t, ok := parseVCTime(until); !ok || !now.Before(t) {
			return "expired"
		}
	}
	if t, ok := parseVCTime(doc["validFrom"]); !ok || t.After(now) {
		return "not-yet-valid"
	}
	return ""
}

// jsString đổi giá trị JSON về chuỗi như String(x) của JavaScript (đủ cho so sánh statusListIndex).
func jsString(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			if e != nil {
				parts[i] = jsString(e)
			}
		}
		return strings.Join(parts, ",")
	case map[string]any:
		return "[object Object]"
	}
	return ""
}

// statusEntriesMatch: credentialStatus của VC (một mục hoặc mảng BitstringStatusListEntry) phải
// có ít nhất một mục và MỌI mục đều mang statusListIndex đúng bằng chỉ số của hàng CSDL (chuỗi
// số hoặc số, so theo dạng chuỗi). Giống vp.service.ts statusEntriesMatch.
func statusEntriesMatch(doc map[string]any, statusIndex int) bool {
	var entries []any
	switch cs := doc["credentialStatus"].(type) {
	case []any:
		entries = cs
	case map[string]any:
		entries = []any{cs}
	}
	if len(entries) == 0 {
		return false
	}
	want := strconv.Itoa(statusIndex)
	for _, e := range entries {
		m, ok := e.(map[string]any)
		if !ok {
			return false
		}
		v, has := m["statusListIndex"]
		got := "undefined"
		if has {
			got = jsString(v)
		}
		if got != want {
			return false
		}
	}
	return true
}

// verify chạy 7 bước kiểm tra độc lập; mỗi bước trả kết quả riêng để giao diện
// chỉ rõ chỗ nào hỏng thay vì chỉ một chữ "không hợp lệ".
//
// P3 (13/11/2026): IPFS chỉ giữ bản trình bày ĐÃ MÃ HOÁ; khoá nằm trong fragment liên
// kết mà máy chủ không bao giờ nhận. Trình duyệt người xác minh giải mã rồi gửi bản rõ
// vpDoc lên; máy chủ chạy 7 bước trên chính bản đó và KHÔNG lưu nó — giống bản TS.
func (a *API) verify(r *http.Request, token string, vpDoc map[string]any) (*Report, error) {
	ctx := r.Context()
	st, blob, err := a.Store.OpenShareToken(ctx, token)
	if err != nil {
		return nil, err
	}
	checks := []Check{}

	// 1. Bản trình bày đã mã hoá còn nằm trong kho chia sẻ (share_blobs), đúng định dạng.
	if ferr := assertShareBlob(blob); ferr == nil {
		checks = append(checks, newCheck("Tải VP từ IPFS", true, "Bản mã còn trong kho chia sẻ có hạn"))
	} else {
		checks = append(checks, newCheck("Tải VP từ IPFS", false, ferr.Error()))
	}

	vp, err := a.Store.VPByID(ctx, st.VPID)
	if err != nil {
		return nil, err
	}

	// 2. Toàn vẹn nội dung VP
	if vpDoc != nil && vp != nil {
		got := auth.SHA3256Hex(vpDoc)
		ok := got == vp.VPHash
		detail := "Hash khớp"
		if !ok {
			detail = "Hash lệch: " + got + " ≠ " + vp.VPHash
		}
		checks = append(checks, newCheck("Toàn vẹn nội dung VP", ok, detail))
	}

	// 3. Chữ ký của holder trên VP
	if vpDoc != nil && vp != nil {
		holder, err := a.Store.EntityByDID(ctx, vp.HolderDID)
		if err != nil {
			return nil, err
		}
		ok, detail := false, "Không tìm thấy khoá công khai của holder"
		if holder != nil {
			if p := a.holderKeyProblem(ctx, holder); p != "" {
				holder, detail = nil, p
			}
		}
		if holder != nil {
			vpProof, _ := vpDoc["proof"].(map[string]any)
			if vpProof != nil && vpProof["type"] == dataintegrity.ProofType {
				// Data Integrity: proof nhúng, proofValue phải trùng bản đã lưu.
				pub, herr := hex.DecodeString(strings.TrimPrefix(strings.ToLower(holder.PublicKeyHex), "0x"))
				if pv, _ := vpProof["proofValue"].(string); pv != vp.ProofValue {
					detail = "proof.proofValue không khớp chữ ký đã ghi"
				} else if herr != nil {
					detail = "Khoá công khai của holder không hợp lệ"
				} else if verr := dataintegrity.Verify(vpDoc, pub, "authentication", vp.HolderDID); verr != nil {
					detail = "Chữ ký Data Integrity không hợp lệ: " + verr.Error()
				} else {
					ok, detail = true, "Chữ ký hợp lệ"
				}
			} else {
				ok = auth.VerifySignature(holder.PublicKeyHex, auth.CanonicalJSON(dataintegrity.StripProof(vpDoc)), vp.ProofValue)
				detail = "Chữ ký hợp lệ"
				if !ok {
					detail = "Chữ ký không khớp khoá công khai của holder"
				}
			}
		}
		checks = append(checks, newCheck("Chữ ký của người trình bày", ok, detail))
	}

	// 4. DID của holder còn hoạt động
	if vp != nil {
		res, derr := a.resolve(r, vp.HolderDID)
		if derr != nil {
			checks = append(checks, newCheck("DID người trình bày còn hiệu lực", false, derr.Error()))
		} else {
			checks = append(checks, newCheck("DID người trình bày còn hiệu lực",
				res.Status == "active", "Trạng thái \""+res.Status+"\" (nguồn: "+res.Source+")"))
		}
	}

	// 5. Từng VC còn hiệu lực (đối chiếu chuỗi).
	// Gói v2: MỘT câu truy vấn cho mọi VC; trạng thái đọc từ bitstring trên chuỗi, MỘT lần
	// get_status_list mỗi issuer × mỗi mục đích — KHÔNG hỏi đích danh từng VC (quyền riêng tư:
	// chuỗi không thấy người xác minh đang quan tâm văn bằng nào). Không đệm. Giữ lại hàng đã
	// đọc để bước 5b và 6 dùng lại. Giống bản TS.
	// GĐ4 (D4): vcId lấy từ CHÍNH bản trình bày (vp.verifiableCredential[].id), không còn lưu ở VP.
	if vcList, isList := vpDoc["verifiableCredential"].([]any); !isList || len(vcList) < 1 || len(vcList) > 20 {
		return nil, httpx.BadRequest("Bản trình bày phải có từ 1 đến 20 văn bằng")
	} else {
		// id đi vào báo cáo (và được lưu ở tuyến /record) nên phải có trần.
		for _, v := range vcList {
			if m, ok := v.(map[string]any); ok {
				if id, ok := m["id"].(string); ok && len(id) > maxStoredField {
					return nil, httpx.BadRequest("id văn bằng: tối đa %d ký tự", maxStoredField)
				}
			}
		}
	}
	ids := []string{}
	holderDID := ""
	if vp != nil {
		holderDID = vp.HolderDID
		if list, ok := vpDoc["verifiableCredential"].([]any); ok {
			for _, v := range list {
				if m, ok := v.(map[string]any); ok {
					if id, ok := m["id"].(string); ok {
						ids = append(ids, id)
					}
				}
			}
		}
	}
	fetched := make([]*db.Credential, len(ids))
	present := []*db.Credential{}
	if len(ids) > 0 {
		rows, err := a.Store.VCsByIDs(ctx, ids)
		if err != nil {
			return nil, err
		}
		byID := map[string]*db.Credential{}
		for i := range rows {
			byID[rows[i].VCID] = &rows[i]
		}
		for i, id := range ids {
			fetched[i] = byID[id]
			if fetched[i] != nil {
				present = append(present, fetched[i])
			}
		}
	}
	// MỘT lời gọi get_batch_status cho mọi lô của các văn bằng này (≤ 64 gốc mỗi lời gọi): dùng cho cả bước 5
	// (trạng thái), 5b (gốc, đơn vị, loại, dải chỉ số, thời điểm neo) — không còn get_root từng gốc.
	presentRoots := make([]string, 0, len(present))
	for _, vc := range present {
		if vc.MerkleRoot != nil && *vc.MerkleRoot != "" {
			presentRoots = append(presentRoots, *vc.MerkleRoot)
		}
	}
	batchBS, batchErr := a.loadBatchStatuses(ctx, presentRoots)
	effs := a.effectiveFrom(present, batchBS, batchErr)
	creds := []CredSummary{}
	allValid := vp != nil && len(ids) > 0
	activeCount := 0
	for i, id := range ids {
		vc := fetched[i]
		if vc == nil {
			allValid = false
			creds = append(creds, CredSummary{VCID: id, Status: "không tìm thấy", IssuerDID: "-", TypeLabel: "-"})
			continue
		}
		eff := effs[vc.VCID]
		if eff.Status != "active" {
			allValid = false
		} else {
			activeCount++
		}
		var replacedBy *string
		if eff.Status == "revoked" {
			replacedBy = vc.ReplacedByVCID
		}
		creds = append(creds, CredSummary{VCID: id, Status: eff.Status, IssuerDID: vc.IssuerDID,
			TypeLabel: vcTypeLabel(vc.VCType), ReplacedBy: replacedBy, Held: eff.Held})
	}
	checks = append(checks, newCheck("Tất cả chứng chỉ còn hiệu lực", allValid,
		strconv.Itoa(activeCount)+"/"+strconv.Itoa(len(creds))+" còn hiệu lực"))

	// 5b. Nội dung văn bằng vẫn khớp bản đã neo trên chuỗi.
	//
	// Bước 5 mới chỉ hỏi "văn bằng này còn hiệu lực không". Nó KHÔNG phát hiện được việc nội
	// dung bị sửa sau khi cấp: đổi điểm trong văn bằng rồi trình bày thì trạng thái vẫn
	// "active". Gói v2: chuỗi không giữ hash từng VC mà giữ GỐC MERKLE của lô, nên ta băm lại
	// CHÍNH bản người xác minh nhận được (P3: máy chủ không giữ bản rõ), lấy lá, đi theo bằng
	// chứng lưu trong CSDL lên gốc, rồi hỏi chuỗi: gốc đó có được neo không, đúng issuer và
	// đúng loại không. Thêm: credentialStatus trong VC phải trỏ đúng chỉ số trạng thái của hàng
	// — lệch thì bước này đỏ (VC mang chỉ số khác sẽ được đối chiếu với bit của VC khác).
	presented := map[string]map[string]any{}
	if list, ok := vpDoc["verifiableCredential"].([]any); ok {
		for _, v := range list {
			if m, ok := v.(map[string]any); ok {
				if id, ok := m["id"].(string); ok {
					presented[id] = m
				}
			}
		}
	}
	// 5a. Thời hạn hiệu lực theo chính bản trình bày (không advisory). Kết hợp trạng thái
	// "expired" từ CSDL để không yếu hơn bước 5.
	now := time.Now()
	timeOK := 0
	timeBad := ""
	for i, id := range ids {
		prob := timeProblem(presented[id], now)
		if prob == "" && fetched[i] != nil && effs[fetched[i].VCID].Status == "expired" {
			prob = "expired"
		}
		switch prob {
		case "":
			timeOK++
		case "expired":
			timeBad += " — hết hạn: " + id
		default:
			timeBad += " — chưa tới ngày hiệu lực: " + id
		}
	}
	checks = append(checks, newCheck("Văn bằng trong thời hạn hiệu lực", len(ids) > 0 && timeOK == len(ids),
		strconv.Itoa(timeOK)+"/"+strconv.Itoa(len(ids))+" trong thời hạn"+timeBad))

	// Trạng thái lô đã đọc MỘT lần ở trên (batchBS); gốc không đọc được hoặc chưa neo → rec nil (không đạt).
	readRoot := func(root string) *chain.BatchStatus {
		if batchErr != nil {
			return nil
		}
		if st := batchBS[root]; st != nil && st.Exists {
			return st
		}
		return nil
	}
	// M-3: khoá công khai issuer đọc MỘT lần mỗi issuer.
	var imu sync.Mutex
	issuerReads := map[string]*issuerRead{}
	issuerKeys := func(addr string) *issuerRead {
		imu.Lock()
		ir := issuerReads[addr]
		if ir == nil {
			ir = &issuerRead{}
			issuerReads[addr] = ir
		}
		imu.Unlock()
		ir.once.Do(func() {
			if ir.ent, ir.err = a.Store.EntityByAddress(ctx, addr); ir.err == nil && rotatedKey(ir.ent) {
				ir.history, ir.current, ir.histErr = a.issuerKeyHistory(ctx, ir.ent)
			}
		})
		return ir
	}
	intact := make([]bool, len(ids))
	problems := make([]string, len(ids)) // lý do không đạt (M-3), cùng thứ tự với ids
	errs := make([]error, len(ids))
	var wg sync.WaitGroup
	for i, vc := range fetched {
		doc, ok := presented[ids[i]]
		if vc == nil || !ok || vc.StatusIndex == nil || vc.MerkleRoot == nil || *vc.MerkleRoot == "" || vc.MerkleProof == nil {
			continue
		}
		wg.Add(1)
		go func(i int, vc *db.Credential, doc map[string]any) {
			defer wg.Done()
			if !statusEntriesMatch(doc, *vc.StatusIndex) {
				return
			}
			ir := issuerKeys(vc.IssuerAddress)
			if ir.err != nil {
				errs[i] = ir.err
				return
			}
			if ir.histErr != nil {
				problems[i] = ids[i] + ": " + ir.histErr.Error()
				return
			}
			var anchoredAt int64
			if len(ir.history) > 0 {
				if rec := readRoot(*vc.MerkleRoot); rec != nil {
					anchoredAt = rec.AnchoredAt
				}
			}
			if p := bindingProblem(doc, vc, issuerKeysAt(ir.ent, ir.history, ir.current, anchoredAt), holderDID); p != "" {
				problems[i] = ids[i] + ": " + p
				return
			}
			leaf, err := merkle.LeafOf(auth.SHA3256Hex(disclosure.Content(doc)))
			if err != nil || !merkle.VerifyProof(leaf, vc.MerkleProof, *vc.MerkleRoot) {
				return
			}
			// Gốc phải do đúng đơn vị neo, đúng loại, và chỉ số trạng thái của văn bằng nằm trong dải của lô.
			rec := readRoot(*vc.MerkleRoot)
			intact[i] = rec != nil && rec.Issuer == vc.IssuerAddress && rec.VCType == vc.VCType &&
				rec.Contains(int64(*vc.StatusIndex))
		}(i, vc, doc)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return nil, e
		}
	}
	allIntact := len(creds) > 0
	intactCount := 0
	reasons := []string{}
	for i, ok := range intact {
		if ok {
			intactCount++
		} else {
			allIntact = false
		}
		if problems[i] != "" {
			reasons = append(reasons, problems[i])
		}
	}
	intactDetail := strconv.Itoa(intactCount) + "/" + strconv.Itoa(len(creds)) + " khớp gốc Merkle đã neo"
	if len(reasons) > 0 {
		intactDetail += " — không đạt: " + strings.Join(reasons, "; ")
	}
	checks = append(checks, newCheck("Nội dung văn bằng khớp bản neo trên chuỗi", allIntact, intactDetail))

	// 5c. Các mục thuộc tính đi kèm nằm ngoài phần băm và ký nên phải khớp danh sách băm đã ký.
	if c, has := checkDisclosures(vpDoc); has {
		checks = append(checks, c)
	}

	// 6. Issuer còn được tin cậy trên chuỗi — P5: hỏi mỗi issuer MỘT lần, song song.
	trust := map[string]bool{}
	var tmu sync.Mutex
	// Bước này chỉ là cảnh báo: fullnode lỗi thì bước 6 báo không đọc được, không làm cả xác minh 502.
	issuerReadFailed := false
	for _, vc := range fetched {
		if vc == nil {
			continue
		}
		if _, dup := trust[vc.IssuerAddress]; dup {
			continue
		}
		trust[vc.IssuerAddress] = false
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			ok, ierr := a.Chain.IsActiveIssuer(ctx, addr)
			tmu.Lock()
			if ierr != nil {
				issuerReadFailed = true
			}
			trust[addr] = ok
			tmu.Unlock()
		}(vc.IssuerAddress)
	}
	wg.Wait()
	allTrusted := !issuerReadFailed && len(creds) > 0
	for _, vc := range fetched {
		allTrusted = allTrusted && vc != nil && trust[vc.IssuerAddress]
	}
	detail := "Tất cả issuer đang hoạt động trên chuỗi"
	if issuerReadFailed {
		detail = "Không đọc được quyền của đơn vị cấp trên chuỗi lúc này"
	} else if !allTrusted {
		detail = "Có issuer đã bị thu hồi/tạm ngưng — văn bằng vẫn hiệu lực cho tới khi cấp trên xem xét"
	}
	// C2 (13/11/2026): thu hồi / tạm ngưng một đơn vị KHÔNG làm văn bằng họ đã cấp mất
	// hiệu lực. Cấp trên xem xét rồi thu hồi theo lô; khi đó bước 5 mới đỏ. Bước này
	// vì vậy chỉ là CẢNH BÁO — giống hệt bản TypeScript.
	step6 := newCheck("Đơn vị cấp còn được tin cậy", allTrusted, detail)
	step6.Advisory = true
	checks = append(checks, step6)

	overall := true
	for _, c := range checks {
		if !c.Passed && !c.Advisory {
			overall = false
		}
	}
	return &Report{
		VPID: st.VPID, HolderDID: st.HolderDID, OverallValid: overall,
		Checks: checks, Credentials: creds, VerifiedAt: time.Now().UTC(),
	}, nil
}

// verifyBody: bản trình bày trình duyệt người xác minh vừa giải mã (P3) — giống zVerifyBody bên TS.
func verifyBody(r *http.Request) (map[string]any, error) {
	var body struct {
		VP map[string]any `json:"vp"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return nil, err
	}
	if body.VP == nil {
		return nil, httpx.BadRequest("vp: bắt buộc — bản trình bày đã giải mã")
	}
	return body.VP, nil
}

func (a *API) VerifyShare(w http.ResponseWriter, r *http.Request) error {
	vpDoc, err := verifyBody(r)
	if err != nil {
		return err
	}
	rep, err := a.verify(r, r.PathValue("token"), vpDoc)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, rep)
	return nil
}

func (a *API) VerifyAndRecord(w http.ResponseWriter, r *http.Request) error {
	vpDoc, err := verifyBody(r)
	if err != nil {
		return err
	}
	c := middleware.ClaimsFrom(r.Context())
	// Kiểm hạn mức trước khi xác minh (đắt); đếm 24 giờ gần nhất trong CSDL.
	if max := a.Cfg.Limits.VerifyRecordDailyPerWal; max > 0 {
		n, err := a.Store.CountVerificationsSince(r.Context(), c.Address, time.Now().Add(-24*time.Hour))
		if err != nil {
			return err
		}
		if n >= max {
			return httpx.TooMany(3600, "Bạn đã lưu quá nhiều kết quả xác minh hôm nay (tối đa %d), thử lại sau", max)
		}
	}
	rep, err := a.verify(r, r.PathValue("token"), vpDoc)
	if err != nil {
		return err
	}
	if err := a.Store.SaveVerification(r.Context(), rep.VPID, c.Address, rep.OverallValid, rep); err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, rep)
	return nil
}

func (a *API) VerifyHistory(w http.ResponseWriter, r *http.Request) error {
	c := middleware.ClaimsFrom(r.Context())
	limit, offset, err := pageParams(r)
	if err != nil {
		return err
	}
	rows, err := a.Store.VerificationHistory(r.Context(), c.Address, limit, offset)
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, rows)
	return nil
}
