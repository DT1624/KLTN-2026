package services

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/sha3"

	"github.com/vnu-trust/backend-go/internal/auth"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/httpx"
)

type IPFS struct {
	cfg  *config.Config
	http *http.Client
	// Nguồn thật của kho mock là bảng ipfs_objects trong CSDL dùng chung; xem
	// chú thích ở db/schema.sql. Giữ nội dung ghim trong bộ nhớ tiến trình làm
	// mất nó sau mỗi lần khởi động lại, và làm nội dung ghim qua backend này vô
	// hình với backend kia.
	pool  *pgxpool.Pool
	mu    sync.RWMutex
	mock  map[string]any // tầng đệm trong tiến trình
	cache *lruCache
	// Cacheable lọc nội dung được vào đệm (tầng handler gán bằng bộ lọc công khai); nil = đệm mọi thứ.
	Cacheable func(any) bool
	// gateway giới hạn số lượt tải cổng đồng thời; nil = không trần.
	gateway  chan struct{}
	flightMu sync.Mutex
	flights  map[string]*flight
}

const cacheTTL = 5 * time.Minute

func NewIPFS(cfg *config.Config, pool *pgxpool.Pool) *IPFS {
	s := &IPFS{
		cfg:     cfg,
		http:    &http.Client{Timeout: 20 * time.Second},
		pool:    pool,
		mock:    map[string]any{},
		cache:   newLRUCache(cfg.Limits.IPFSCacheMaxBytes, cfg.Limits.IPFSCacheMaxEntries),
		flights: map[string]*flight{},
	}
	if n := cfg.Limits.IPFSGatewayConcurrency; n > 0 {
		s.gateway = make(chan struct{}, n)
	}
	return s
}

func (s *IPFS) remember(cid string, body any, size int) {
	if s.Cacheable == nil || s.Cacheable(body) {
		s.cache.put(cid, body, size)
	}
}

// Pinned trả kết quả ghim đã có của ĐÚNG nội dung này (nil nếu chưa): ghim lại không tốn hạn ngạch
// và không gọi Pinata. Lỗi đọc CSDL coi như chưa có.
func (s *IPFS) Pinned(ctx context.Context, content any) *PinResult {
	raw, err := json.Marshal(content)
	if err != nil {
		return nil
	}
	var cid string
	if s.cfg.IPFSProvider == "mock" {
		cid = mockCID([]byte(auth.CanonicalJSON(content)))
		s.mu.RLock()
		_, ok := s.mock[cid]
		s.mu.RUnlock()
		if !ok {
			var one int
			if s.pool == nil || s.pool.QueryRow(ctx, `SELECT 1 FROM ipfs_objects WHERE cid = $1`, cid).Scan(&one) != nil {
				return nil
			}
		}
	} else if s.pool == nil || s.pool.QueryRow(ctx,
		`SELECT cid FROM ipfs_objects WHERE content = $1::jsonb LIMIT 1`, string(raw)).Scan(&cid) != nil {
		return nil
	}
	return &PinResult{CID: cid, URL: s.cfg.IPFSGateway + "/" + cid, Size: len(raw)}
}

// scrub bỏ JWT và địa chỉ cổng khỏi chuỗi lỗi trước khi ghi log.
func (s *IPFS) scrub(msg string) string {
	secrets := []string{s.cfg.PinataJWT, s.cfg.IPFSGateway, s.cfg.PinataAPIURL}
	for _, u := range []string{s.cfg.IPFSGateway, s.cfg.PinataAPIURL} {
		if p, err := url.Parse(u); err == nil {
			secrets = append(secrets, p.Host, p.Hostname())
		}
	}
	for _, v := range secrets {
		if v != "" {
			msg = strings.ReplaceAll(msg, v, "[ẩn]")
		}
	}
	if len(msg) > 500 {
		msg = msg[:500]
	}
	return msg
}

// persistMock ghi nội dung mock vào CSDL dùng chung. Trùng CID thì bỏ qua —
// cùng CID nghĩa là cùng nội dung, đó chính là ý nghĩa của định địa chỉ theo
// nội dung. Lỗi ghi KHÔNG làm hỏng thao tác chính: nội dung vẫn còn trong bộ
// nhớ tiến trình nên lần đọc ngay sau đó vẫn chạy.
func (s *IPFS) persistMock(ctx context.Context, cid string, content any) {
	if s.pool == nil {
		return
	}
	raw, err := json.Marshal(content)
	if err != nil {
		return
	}
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO ipfs_objects (cid, content) VALUES ($1, $2) ON CONFLICT (cid) DO NOTHING`,
		cid, raw); err != nil {
		slog.Error("không lưu được nội dung mock vào CSDL", "err", err, "cid", cid)
	}
}

type PinResult struct {
	CID  string `json:"cid"`
	URL  string `json:"url"`
	Size int    `json:"size"`
}

const base32Alphabet = "abcdefghijklmnopqrstuvwxyz234567"

// mockCID sinh CID tất định có ĐÚNG hình dạng CIDv1 base32 (b + 58 ký tự),
// nếu không sẽ bị chính bộ kiểm tra CID của backend từ chối.
func mockCID(raw []byte) string {
	h1 := sha3.Sum256(raw)
	// Không dùng append(raw, ...) trực tiếp: nếu raw còn dư sức chứa thì append
	// sẽ ghi đè lên mảng nền của chính raw. Tạo lát mới cho chắc chắn.
	suffixed := make([]byte, 0, len(raw)+2)
	suffixed = append(suffixed, raw...)
	suffixed = append(suffixed, '#', '2')
	h2 := sha3.Sum256(suffixed)

	seed := make([]byte, 0, 64)
	seed = append(seed, h1[:]...)
	seed = append(seed, h2[:]...)
	var sb strings.Builder
	sb.WriteString("bafkrei")
	for i := 0; i < 52; i++ {
		sb.WriteByte(base32Alphabet[int(seed[i])%32])
	}
	return sb.String()
}

func (s *IPFS) PinJSON(ctx context.Context, content any, name string) (*PinResult, error) {
	raw, err := json.Marshal(content)
	if err != nil {
		return nil, httpx.BadRequest("Nội dung không tuần tự hoá được: %v", err)
	}

	if s.cfg.IPFSProvider == "mock" {
		// Dùng bản tuần tự hoá TẤT ĐỊNH chứ không phải json.Marshal, để CID sinh
		// ra giống nhau cho cùng một nội dung (không phụ thuộc thứ tự khoá).
		cid := mockCID([]byte(auth.CanonicalJSON(content)))
		s.mu.Lock()
		s.mock[cid] = content
		s.mu.Unlock()
		s.persistMock(ctx, cid, content)
		return &PinResult{CID: cid, URL: s.cfg.IPFSGateway + "/" + cid, Size: len(raw)}, nil
	}

	body, _ := json.Marshal(map[string]any{
		"pinataContent":  content,
		"pinataMetadata": map[string]any{"name": name},
		"pinataOptions":  map[string]any{"cidVersion": 1},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		s.cfg.PinataAPIURL+"/pinning/pinJSONToIPFS", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.cfg.PinataJWT)

	// Chi tiết lỗi chỉ vào log (đã che JWT, URL); client nhận một câu chung.
	const pinFailed = "Không ghim được nội dung lên IPFS, thử lại sau"
	res, err := s.http.Do(req)
	if err != nil {
		slog.Warn("không gọi được Pinata", "err", s.scrub(err.Error()))
		return nil, httpx.Upstream(pinFailed)
	}
	defer res.Body.Close()

	out, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode >= 400 {
		slog.Warn("Pinata trả lỗi", "status", res.StatusCode, "body", s.scrub(string(out)))
		return nil, httpx.Upstream(pinFailed)
	}
	var pr struct {
		IpfsHash string `json:"IpfsHash"`
		PinSize  int    `json:"PinSize"`
	}
	if err := json.Unmarshal(out, &pr); err != nil {
		return nil, httpx.Upstream("Phản hồi Pinata không đọc được")
	}
	if _, err := httpx.CID(pr.IpfsHash, "IpfsHash"); err != nil {
		return nil, httpx.Upstream("Pinata trả CID không hợp lệ")
	}
	// Ghi kèm bản sao vào ipfs_objects và đệm: gateway công cộng giới hạn theo IP
	// (Render bị 429), nên tài liệu do chính hệ thống ghim phải đọc được từ CSDL.
	// Lỗi ghi chỉ cảnh báo, không làm hỏng phản hồi vì Pinata đã ghim thành công.
	s.remember(pr.IpfsHash, content, len(raw))
	if s.pool != nil {
		if _, err := s.pool.Exec(ctx,
			`INSERT INTO ipfs_objects (cid, content) VALUES ($1, $2) ON CONFLICT (cid) DO NOTHING`,
			pr.IpfsHash, raw); err != nil {
			slog.Warn("không lưu được bản sao nội dung đã ghim vào CSDL", "err", err, "cid", pr.IpfsHash)
		}
	}
	return &PinResult{CID: pr.IpfsHash, URL: s.cfg.IPFSGateway + "/" + pr.IpfsHash, Size: pr.PinSize}, nil
}

func (s *IPFS) FetchJSON(ctx context.Context, cid string) (any, error) {
	if v, ok := s.cache.get(cid); ok {
		return v, nil
	}
	s.mu.RLock()
	if v, ok := s.mock[cid]; ok && s.cfg.IPFSProvider == "mock" {
		s.mu.RUnlock()
		return v, nil
	}
	s.mu.RUnlock()

	return s.once(ctx, cid, func(ctx context.Context) (any, error) { return s.load(ctx, cid) })
}

// load đọc nội dung khi đệm không có: CSDL trước, cổng IPFS sau.
func (s *IPFS) load(ctx context.Context, cid string) (any, error) {
	if s.cfg.IPFSProvider == "mock" {
		// Không có trong bộ nhớ tiến trình -> đọc từ CSDL dùng chung. Đây là
		// đường đi thường gặp nhất sau một lần khởi động lại, hoặc khi nội dung
		// được backend kia ghim.
		if s.pool == nil {
			return nil, httpx.BadRequest("Không tìm thấy CID %s trong kho mock", cid)
		}
		var raw []byte
		if err := s.pool.QueryRow(ctx,
			`SELECT content FROM ipfs_objects WHERE cid = $1`, cid).Scan(&raw); err != nil {
			return nil, httpx.BadRequest("Không tìm thấy CID %s trong kho mock", cid)
		}
		var body any
		if err := json.Unmarshal(raw, &body); err != nil {
			return nil, httpx.BadRequest("Nội dung CID %s trong kho mock không đọc được", cid)
		}
		s.mu.Lock()
		s.mock[cid] = body
		s.mu.Unlock()
		return body, nil
	}

	// Chế độ pinata: thử bảng ipfs_objects trước để DID ghi lúc còn mock vẫn đọc được.
	if s.pool != nil {
		var stored []byte
		if err := s.pool.QueryRow(ctx,
			`SELECT content FROM ipfs_objects WHERE cid = $1`, cid).Scan(&stored); err == nil {
			var hit any
			if err := json.Unmarshal(stored, &hit); err == nil {
				s.remember(cid, hit, len(stored))
				return hit, nil
			}
		}
	}

	// Đầy thì báo bận ngay, không xếp hàng giữ kết nối tới 20 giây.
	if s.gateway != nil {
		select {
		case s.gateway <- struct{}{}:
			defer func() { <-s.gateway }()
		default:
			return nil, httpx.Busy(2, "Hệ thống đang bận đọc nội dung IPFS, thử lại sau")
		}
	}
	const fetchFailed = "Không đọc được nội dung từ IPFS, thử lại sau"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.IPFSGateway+"/"+cid, nil)
	if err != nil {
		return nil, err
	}
	res, err := s.http.Do(req)
	if err != nil {
		slog.Warn("không gọi được cổng IPFS", "cid", cid, "err", s.scrub(err.Error()))
		return nil, httpx.Upstream(fetchFailed)
	}
	defer res.Body.Close()
	if res.StatusCode >= 400 {
		slog.Warn("cổng IPFS trả lỗi", "cid", cid, "status", res.StatusCode)
		return nil, httpx.Upstream(fetchFailed)
	}

	limit := s.cfg.Limits.IPFSFetchMaxBytes
	if limit <= 0 {
		limit = defaultFetchBytes
	}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if len(raw) > limit {
		return nil, httpx.Upstream("Nội dung CID %s vượt quá %d byte", cid, limit)
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, httpx.Upstream("Nội dung CID %s không phải JSON hợp lệ", cid)
	}

	s.remember(cid, body, len(raw))
	return body, nil
}
