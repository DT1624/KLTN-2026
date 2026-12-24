// Package handlers cài đặt các tuyến API, giữ đúng hợp đồng với backend TypeScript.
package handlers

import (
	"context"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

type API struct {
	Cfg   *config.Config
	Store *services.Store
	Chain *chain.Client
	IPFS  *services.IPFS

	// Đệm cho /stats, dựng lười ở lần gọi đầu để New() giữ nguyên chữ ký.
	statsOnce sync.Once
	stats     *ttlCache[map[string]any]

	// Đệm 5 giây cho GET /status/{issuer}/{purpose}, dựng lười như stats.
	statusOnce sync.Once
	statusDocs *keyedCache

	// Danh sách vai trò / DID đọc từ chuỗi (roster.go), dựng lười.
	rosterOnce sync.Once
	roster     *snapshotCache

	// Số yêu cầu xác minh còn hạn theo tài khoản (vprequest.go), chỉ trong bộ nhớ.
	vpOpen vpOpenCount

	// Số đợt ghép mã sinh viên còn hạn theo tài khoản (pairing.go), chỉ trong bộ nhớ.
	pairOpen pairOpenCount

	// Ví vòi phí giao dịch (gas.go); nil = vòi tắt. main.go gán sau khi qua các rào khởi động.
	Tap *chain.Tap

	// Hạn mức IP và ví trong bộ nhớ của POST /gas/drip, dựng lười.
	gasOnce          sync.Once
	gasLimiter       *middleware.RateLimiter
	gasWalletLimiter *middleware.RateLimiter

	// Hạn ngạch ghim IPFS trong ngày và tổng byte bản mã chia sẻ (limits.go).
	pinQuota   dayQuota
	shareBytes byteTally

	// Hạn ngạch ghi danh trong ngày và xô theo địa chỉ ví của /auth/challenge (Routes gán).
	registerQuota  dayQuota
	challengeLimit *middleware.RateLimiter

	// Đệm hiển thị GET authority/root (authority.go).
	rootView rootCache

	// Bộ gom số đo vận hành (main.go bọc bộ định tuyến) và đệm của GET /admin/metrics (metrics.go).
	Metrics      *middleware.Metrics
	adminMetrics adminMetricsCache
}

func New(cfg *config.Config, st *services.Store, cc *chain.Client, ip *services.IPFS) *API {
	if ip != nil {
		// Chỉ nội dung hai tuyến công khai chịu phát lại mới được giữ trong đệm.
		ip.Cacheable = func(v any) bool {
			m, ok := v.(map[string]any)
			return ok && (isPublicPinned(m) || isDelegationCredential(m))
		}
	}
	return &API{Cfg: cfg, Store: st, Chain: cc, IPFS: ip, Metrics: middleware.NewMetrics()}
}

// queryInt đọc tham số số nguyên. Giá trị sai hoặc ngoài khoảng trả 400 — giống
// zod bên TypeScript. Trước đây lặng lẽ thay bằng mặc định: cùng ?limit=100000
// mà TS trả 400 còn Go trả 200 (L-05).
//
// Khoá có mặt nhưng rỗng (?limit=) là 400, không rơi về mặc định (đồng bộ với TS, vòng 89).
func queryInt(r *http.Request, key string, def, min, max int) (int, error) {
	q := r.URL.Query()
	if !q.Has(key) {
		return def, nil
	}
	n, err := strconv.Atoi(q.Get(key))
	if err != nil || n < min || n > max {
		return 0, httpx.BadRequest("%s: phải là số nguyên trong khoảng %d..%d", key, min, max)
	}
	return n, nil
}

// reLowerRoot: gốc Merkle ở dạng duy nhất 0x + 64 hex chữ thường (như được lưu trong CSDL).
var reLowerRoot = regexp.MustCompile(`^0x[0-9a-f]{64}$`)

// pageParams đọc ?limit=&offset= cho các tuyến danh sách (S2, vòng 89): limit mặc định 50, trần
// 100; offset 0..MaxInt32. Khoá truy vấn lạ (ngoài extra) → 400, trả TRƯỚC khi kiểm limit/offset.
func pageParams(r *http.Request, extra ...string) (limit, offset int, err error) {
	for k := range r.URL.Query() {
		if k != "limit" && k != "offset" && !slices.Contains(extra, k) {
			return 0, 0, httpx.BadRequest("Tham số không được nhận: %s", k)
		}
	}
	limit, err = queryInt(r, "limit", 50, 1, 100)
	if err != nil {
		return 0, 0, err
	}
	offset, err = queryInt(r, "offset", 0, 0, math.MaxInt32)
	if err != nil {
		return 0, 0, err
	}
	return limit, offset, nil
}

// Health báo trạng thái máy chủ. verifyOnChain nói rõ có đang kiểm chứng trên
// chuỗi hay không: công khai ra để giao diện cảnh báo được và để bộ kiểm thử
// biết đang ở chế độ nào — chạy không kiểm chứng mà im lặng là chỗ dễ nhầm nhất.
func (a *API) Health(w http.ResponseWriter, _ *http.Request) error {
	httpx.OK(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"backend":       "go",
		"verifyOnChain": a.Cfg.VerifyOnChain,
		// Công khai để giao diện biết có xin được phí giao dịch không; cố ý KHÔNG có địa chỉ ví vòi.
		"gasTap": map[string]any{
			"enabled":         a.Tap != nil,
			"amountOctas":     a.Cfg.GasTapAmountOctas,
			"minBalanceOctas": a.Cfg.GasTapMinBalanceOctas,
		},
	})
	return nil
}

// Stats trả số liệu tổng quan cho trang chủ, đệm 5 giây — xem ttlcache.go.
func (a *API) Stats(w http.ResponseWriter, r *http.Request) error {
	a.statsOnce.Do(func() {
		a.stats = newTTLCache(5*time.Second, a.computeStats)
	})
	data, err := a.stats.Get(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, http.StatusOK, data)
	return nil
}

func (a *API) computeStats(ctx context.Context) (map[string]any, error) {
	// Một lời gọi get_overview (bộ đếm O(1) theo trạng thái) thay đếm riêng, get_root_admin, root_count và
	// toàn bộ ảnh chụp danh sách: số đếm không còn phụ thuộc số mục.
	ov, err := a.Chain.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	// admins/issuers = tổng ba trạng thái (active + suspended + revoked); active* = đang hoạt động.
	admins := int(ov.AdminActive + ov.AdminSuspended + ov.AdminRevoked)
	issuers := int(ov.IssuerActive + ov.IssuerSuspended + ov.IssuerRevoked)

	// Chế độ VERIFY_ONCHAIN=false không gọi fullnode: không có chuỗi thì không
	// có ledger version, và không nên tốn một vòng mạng cho mỗi lần xem trang chủ.
	chainID := a.Cfg.ChainID
	var ledgerVersion any
	if !a.Chain.Offline() {
		health, err := a.Chain.Health(ctx)
		if err != nil {
			return nil, err
		}
		chainID = health.ChainID
		ledgerVersion = health.LedgerVersion
	}

	// Trả null (không phải chuỗi rỗng) khi chưa đọc được root admin, để khớp
	// đúng backend TypeScript — đây là loại lệch mà bộ parity từng bắt được.
	var rootAdmin any
	if ov.Root != "" {
		rootAdmin = ov.Root
	}

	// Chuỗi không đếm văn bằng toàn cục. credentials là số văn bằng trong CHỈ MỤC
	// (luôn "db-index"); batches là số gốc Merkle đã neo (batch_count; offline đếm chỉ mục).
	credentials := a.Store.CredentialCount(ctx)

	return map[string]any{
		"admins":            admins,
		"issuers":           issuers,
		"activeAdmins":      ov.AdminActive,
		"activeIssuers":     ov.IssuerActive,
		"activeDids":        ov.DIDActive,
		"dids":              ov.DIDActive + ov.DIDSuspended + ov.DIDRevoked,
		"credentials":       credentials,
		"credentialsSource": "db-index",
		"batches":           ov.BatchCount,
		"batchesSource":     a.chainSource(),
		"chainId":           chainID,
		"ledgerVersion":     ledgerVersion,
		"rootAdmin":         rootAdmin,
		"rosterVersion":     ov.RosterVersion,
		"contract":          a.Cfg.ContractAddress,
	}, nil
}

// maxPinBytes — giới hạn một lần ghim khi cấu hình không đặt PIN_MAX_BYTES. DID Document và chứng thư
// uỷ quyền thật chỉ vài KB.
const maxPinBytes = 32 << 10

// PinIPFS ghim JSON lên IPFS. Cần đăng nhập để không bị lạm dụng làm kho lưu trữ.
// GetIPFS: đọc nội dung đã ghim theo CID — như một gateway IPFS. Từ P3, thứ nằm ở
// đây là DID Document (công khai). C4: phong bì văn bằng và bản trình bày đã mã hoá
// KHÔNG được phát lại (404); blob chia sẻ lấy qua GET /verify/share/{token}.
func (a *API) GetIPFS(w http.ResponseWriter, r *http.Request) error {
	cid, err := httpx.CID(r.PathValue("cid"), "cid")
	if err != nil {
		return err
	}
	v, err := a.IPFS.FetchJSON(r.Context(), cid)
	if err != nil {
		return err
	}
	if !isPublicPinned(v) {
		return httpx.NotFound("Không có nội dung công khai tại CID này")
	}
	httpx.OK(w, http.StatusOK, v)
	return nil
}

// GetApproval: chứng thư phê duyệt đơn vị cấp là công khai, vì CID và băm của nó đã
// nằm trên chuỗi (get_info) và trình duyệt tự băm để đối chiếu. Chỉ phục vụ đúng loại
// VNUDelegationCredential; cố ý không mở rộng isPublicPinned để GET /api/ipfs/{cid}
// không phát lại thứ khác.
func (a *API) GetApproval(w http.ResponseWriter, r *http.Request) error {
	cid, err := httpx.CID(r.PathValue("cid"), "cid")
	if err != nil {
		return err
	}
	const notFound = "Không có chứng thư phê duyệt tại CID này"
	v, err := a.IPFS.FetchJSON(r.Context(), cid)
	if err != nil {
		// Lỗi 4xx (mock không có CID) coi là không có chứng thư; 5xx/502 giữ nguyên.
		if he, ok := err.(*httpx.Error); ok && he.Status >= 400 && he.Status < 500 {
			return httpx.NotFound(notFound)
		}
		return err
	}
	obj, ok := v.(map[string]any)
	if !ok || !isDelegationCredential(obj) {
		return httpx.NotFound(notFound)
	}
	httpx.OK(w, http.StatusOK, v)
	return nil
}

// isDelegationCredential: `type` là mảng có phần tử "VNUDelegationCredential" (VC 2.0). Gói v3 không còn đọc
// dạng JSON phẳng cũ (`type` là chuỗi).
func isDelegationCredential(obj map[string]any) bool {
	if t, ok := obj["type"].([]any); ok {
		for _, e := range t {
			if s, ok := e.(string); ok && s == "VNUDelegationCredential" {
				return true
			}
		}
	}
	return false
}

func (a *API) PinIPFS(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		JSON map[string]any `json:"json"`
		Name string         `json:"name"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return err
	}
	if body.JSON == nil {
		return httpx.BadRequest("json: nội dung cần ghim phải là một đối tượng")
	}
	if len(body.Name) == 0 || len(body.Name) > 120 {
		return httpx.BadRequest("name: tên phải dài 1..120 ký tự")
	}
	// Văn bằng/DID Document thật chỉ vài KB. Không giới hạn thì bất kỳ ai tự đăng
	// ký được tài khoản holder đều ghim được ~2 MB mỗi yêu cầu vào bảng
	// ipfs_objects (hoặc tiêu hạn mức Pinata) — S-07.
	limit := a.Cfg.Limits.PinMaxBytes
	if limit <= 0 {
		limit = maxPinBytes
	}
	if n := len(auth.CanonicalJSON(body.JSON)); n > limit {
		return httpx.TooLarge("Nội dung ghim %d byte, vượt giới hạn %d byte", n, limit)
	}
	// Chỉ DID Document hoặc chứng thư uỷ quyền: không biến kho ghim thành chỗ chứa JSON tuỳ ý
	// (văn bằng dạng rõ, dữ liệu cá nhân). Kiểm sau các kiểm hình dạng và kích thước (rẻ trước).
	if !isPublicPinned(body.JSON) && !isDelegationCredential(body.JSON) {
		return httpx.BadRequest("Chỉ ghim DID Document hoặc chứng thư uỷ quyền")
	}
	// Chỉ ghim thứ của chính người đăng nhập, không làm kho hộ người khác.
	e, err := a.Store.RequireEntity(r.Context(), middleware.ClaimsFrom(r.Context()).Address)
	if err != nil {
		return err
	}
	if isPublicPinned(body.JSON) {
		if id, _ := body.JSON["id"].(string); id != e.DID {
			return httpx.Forbidden("Chỉ ghim được DID Document của chính tài khoản đang đăng nhập")
		}
	}
	if isDelegationCredential(body.JSON) && !signedByKey(body.JSON, e.PublicKeyHex) {
		return httpx.Forbidden("Chỉ ghim được chứng thư uỷ quyền do chính bạn ký")
	}
	// Ghim lại đúng nội dung đã có: không tính hạn ngạch, không gọi Pinata.
	if res := a.IPFS.Pinned(r.Context(), body.JSON); res != nil {
		httpx.OK(w, http.StatusCreated, res)
		return nil
	}
	now := time.Now()
	lim := a.Cfg.Limits
	switch overKey, overTotal := a.pinQuota.reserve(e.Address, lim.PinDailyPerWallet, lim.PinDailyTotal, now); {
	case overKey:
		return httpx.TooMany(secondsToNextDay(now), "Bạn đã ghim quá nhiều nội dung hôm nay (tối đa %d), hãy thử lại vào ngày mai", lim.PinDailyPerWallet)
	case overTotal:
		return httpx.Busy(secondsToNextDay(now), "Hệ thống đã đạt giới hạn ghim trong ngày, thử lại sau")
	}
	res, err := a.IPFS.PinJSON(r.Context(), body.JSON, body.Name)
	if err != nil {
		a.pinQuota.release(e.Address)
		return err
	}
	httpx.OK(w, http.StatusCreated, res)
	return nil
}
