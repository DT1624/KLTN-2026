// Package config nạp và kiểm tra cấu hình môi trường ngay lúc khởi động.
// Thiếu biến bắt buộc thì dừng ngay thay vì chết giữa chừng khi đã nhận request.
package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Env            string
	Port           int
	FrontendOrigin []string

	DBHost, DBName, DBUser, DBPassword string
	DBPort                             int
	DBPoolMax                          int
	// DBSSLMode truyền thẳng cho pgx (disable | require | verify-full).
	// Postgres dịch vụ (Neon, Supabase) bắt buộc SSL nên khi triển khai đặt "require".
	DBSSLMode string

	JWTSecret string
	JWTExpiry time.Duration

	ChainFullnode   string
	ChainID         int
	RateLimitPerMin int
	AuthRateLimit   int
	// TrustProxyHops: số proxy tin cậy đứng trước server. 0 = lấy IP từ kết nối
	// TCP; 1 = lấy từ X-Forwarded-For do proxy của nhà cung cấp (vd. Render) thêm.
	// Sai số này thì mọi người dùng chung một IP và chung một hạn mức.
	TrustProxyHops  int
	ContractAddress string
	VerifyOnChain   bool

	IPFSProvider string
	PinataJWT    string
	IPFSGateway  string
	// PinataAPIURL chỉ để test (giả Pinata); mặc định API thật.
	PinataAPIURL string

	DIDMethod string

	// GĐ4 (D3): số ngày giữ phong bì sau khi holder xác nhận đã nhận (ack, keep=false), và chu kỳ
	// dọn nền (giây) — dọn phong bì quá hạn, challenge, blob chia sẻ.
	InboxRetentionDays int
	PurgeIntervalSec   int

	// InboxUnclaimedTTLDays: phong bì chưa ai nhận (delivered_at NULL) quá số ngày này bị xoá;
	// 0 = tắt. Không đụng phong bì đã nhận/giữ hộ.
	InboxUnclaimedTTLDays int

	// Dò lô lạ: chu kỳ quét (giây, 0 = tắt) và ân hạn trước khi hiện cảnh báo (lô vừa neo có thể đang tải chỉ mục).
	ChainWatchIntervalSec int
	ChainWatchGraceSec    int

	// Vòi phí giao dịch (Aptos testnet không có faucet gọi bằng máy): dịch vụ giữ khoá MỘT ví vòi riêng
	// chỉ để trả gas, cấp cho chính ví đang đăng nhập. Thiếu GasTapKey thì vòi tắt, dịch vụ vẫn chạy.
	GasTapKey             GasTapSecret
	GasTapAmountOctas     int64 // mỗi lần cấp
	GasTapMinBalanceOctas int64 // chỉ cấp khi số dư của ví nhỏ hơn mức này
	GasTapFloorOctas      int64 // số vòi giữ lại cho gas của chính nó
	GasTapPerAddrDay      int
	GasTapPerIPDay        int
	GasTapDailyMax        int

	// ChainAPIKey: khoá API fullnode (Aptos/Geomi), gửi ở header Authorization: Bearer. Tuỳ chọn;
	// thiếu thì gọi ẩn danh như cũ (hạn mức theo IP thấp hơn).
	ChainAPIKey ChainAPIKeySecret

	// Limits: các trần chống gọi spam và cạn tài nguyên (limits.go).
	Limits Limits
}

// GasTapSecret là seed Ed25519 của ví vòi. Kiểu riêng để in cả struct cấu hình (%v, %+v, slog, JSON)
// không bao giờ lộ khoá; muốn đọc phải gọi Reveal() một cách tường minh.
type GasTapSecret string

func (GasTapSecret) String() string {
	return "[ẩn]"
}

func (GasTapSecret) GoString() string {
	return "[ẩn]"
}

func (GasTapSecret) MarshalJSON() ([]byte, error) {
	return []byte(`"[ẩn]"`), nil
}

func (s GasTapSecret) Reveal() string {
	return string(s)
}

// ChainAPIKeySecret là khoá API fullnode (tuỳ chọn, nâng hạn mức gọi). Kiểu riêng như GasTapSecret
// để in cấu hình không lộ khoá.
type ChainAPIKeySecret string

func (ChainAPIKeySecret) String() string {
	return "[ẩn]"
}

func (ChainAPIKeySecret) GoString() string {
	return "[ẩn]"
}

func (ChainAPIKeySecret) MarshalJSON() ([]byte, error) {
	return []byte(`"[ẩn]"`), nil
}

func (s ChainAPIKeySecret) Reveal() string {
	return string(s)
}

// GasTapMinBalanceFloor: giao diện (ensureGas) coi ví đủ gas khi số dư từ mức này trở lên; ngưỡng cấp của
// vòi phải không thấp hơn, nếu không ví có số dư giữa hai mức sẽ không được cấp mà giao diện vẫn đòi thêm.
const GasTapMinBalanceFloor = 20_000_000

// GasTapChainAllowed: vòi chỉ chạy trên testnet Aptos (chain id 2) hoặc chuỗi cục bộ thử (4). TUYỆT ĐỐI
// không cho 1 (mainnet): khoá vòi nằm trên máy chủ nên chỉ được giữ giá trị không có thật.
func GasTapChainAllowed(id int) bool { return id == 2 || id == 4 }

var addrRe = regexp.MustCompile(`^0x[0-9a-fA-F]{1,64}$`)

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) (int, error) {
	raw := env(key, "")
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s phải là số nguyên, nhận được %q", key, raw)
	}
	return n, nil
}

// Load đọc cấu hình từ biến môi trường và trả lỗi mô tả rõ chỗ sai.
func Load() (*Config, error) {
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, "  - "+fmt.Sprintf(format, a...)) }

	port, err := envInt("PORT", 4001)
	if err != nil {
		add("%v", err)
	}
	dbPort, err := envInt("DB_PORT", 5432)
	if err != nil {
		add("%v", err)
	}
	poolMax, err := envInt("DB_POOL_MAX", 10)
	if err != nil {
		add("%v", err)
	}
	chainID, err := envInt("CHAIN_ID", 2) // Aptos testnet (đổi từ 250 = Movement, 24/12/2026)
	if err != nil {
		add("%v", err)
	}
	// Rộng vì cả trường có thể chung một IP; chặn từng người bằng xô theo ví và theo tuyến (limits.go).
	rateLimit, err := envInt("RATE_LIMIT_PER_MIN", 6000)
	if err != nil {
		add("%v", err)
	}
	authRateLimit, err := envInt("AUTH_RATE_LIMIT_PER_MIN", 2000)
	if err != nil {
		add("%v", err)
	}
	proxyHops, err := envInt("TRUST_PROXY_HOPS", 0)
	if err != nil || proxyHops < 0 {
		add("TRUST_PROXY_HOPS phải là số nguyên không âm")
	}
	inboxDays, err := envInt("INBOX_RETENTION_DAYS", 30)
	if err != nil || inboxDays < 1 {
		add("INBOX_RETENTION_DAYS phải là số nguyên dương")
	}
	purgeSec, err := envInt("PURGE_INTERVAL_SEC", 3600)
	if err != nil || purgeSec < 1 {
		add("PURGE_INTERVAL_SEC phải là số nguyên dương")
	}
	unclaimedDays, err := envInt("INBOX_UNCLAIMED_TTL_DAYS", 90)
	if err != nil || unclaimedDays < 0 {
		add("INBOX_UNCLAIMED_TTL_DAYS phải là số nguyên không âm (0 = tắt)")
	}
	watchSec, err := envInt("CHAIN_WATCH_INTERVAL_SEC", 600)
	if err != nil || watchSec < 0 {
		add("CHAIN_WATCH_INTERVAL_SEC phải là số nguyên không âm (0 = tắt)")
	}
	watchGrace, err := envInt("CHAIN_WATCH_GRACE_SEC", 900)
	if err != nil || watchGrace < 0 {
		add("CHAIN_WATCH_GRACE_SEC phải là số nguyên không âm")
	}
	sslMode := env("DB_SSLMODE", "disable")
	switch sslMode {
	case "disable", "require", "verify-full":
	default:
		add("DB_SSLMODE phải là disable, require hoặc verify-full, nhận %q", sslMode)
	}

	secret := env("JWT_SECRET", "")
	if len(secret) < 32 {
		add("JWT_SECRET phải dài ít nhất 32 ký tự (hiện %d)", len(secret))
	}

	contract := env("CONTRACT_ADDRESS", "")
	if !addrRe.MatchString(contract) {
		add("CONTRACT_ADDRESS không hợp lệ: %q", contract)
	}

	expiry, err := time.ParseDuration(env("JWT_EXPIRY", "8h"))
	if err != nil {
		add("JWT_EXPIRY không đúng định dạng thời lượng: %v", err)
	}

	provider := env("IPFS_PROVIDER", "mock")
	if provider != "mock" && provider != "pinata" {
		add("IPFS_PROVIDER phải là mock hoặc pinata, nhận %q", provider)
	}
	pinata := env("PINATA_JWT", "")
	if provider == "pinata" && pinata == "" {
		add("IPFS_PROVIDER=pinata nhưng thiếu PINATA_JWT")
	}

	// Khớp z.enum của backend TS: không đặt thì lấy mặc định; đã đặt (kể cả rỗng)
	// thì phải đúng nguyên văn một giá trị trong tập.
	nodeEnv := "development"
	if v, ok := os.LookupEnv("NODE_ENV"); ok {
		nodeEnv = v
		switch v {
		case "development", "test", "production":
		default:
			add("NODE_ENV phải là development, test hoặc production, nhận %q", v)
		}
	}
	verifyRaw := "true"
	if v, ok := os.LookupEnv("VERIFY_ONCHAIN"); ok {
		verifyRaw = v
		if v != "true" && v != "false" {
			add("VERIFY_ONCHAIN phải là true hoặc false, nhận %q", v)
		}
	}

	// Vòi phí giao dịch: parse luôn, nhưng chỉ đòi các rào khi có khoá (không có khoá = vòi tắt).
	tapKey := strings.TrimPrefix(strings.TrimSpace(env("GAS_TAP_KEY", "")), "0x")
	tapAmount, err := envInt("GAS_TAP_AMOUNT_OCTAS", 30_000_000)
	if err != nil {
		add("%v", err)
	}
	tapMin, err := envInt("GAS_TAP_MIN_BALANCE_OCTAS", GasTapMinBalanceFloor)
	if err != nil {
		add("%v", err)
	}
	tapPerAddr, err := envInt("GAS_TAP_PER_ADDR_DAY", 3)
	if err != nil {
		add("%v", err)
	}
	tapPerIP, err := envInt("GAS_TAP_PER_IP_DAY", 600)
	if err != nil {
		add("%v", err)
	}
	tapDaily, err := envInt("GAS_TAP_DAILY_MAX", 1000)
	if err != nil {
		add("%v", err)
	}
	tapFloor, err := envInt("GAS_TAP_FLOOR_OCTAS", 500_000_000)
	if err != nil {
		add("%v", err)
	}
	if tapKey != "" {
		// Không bao giờ đưa giá trị khoá vào thông điệp lỗi.
		if b, derr := hex.DecodeString(tapKey); derr != nil || len(b) != 32 {
			add("GAS_TAP_KEY phải là seed Ed25519 32 byte dạng hex (64 ký tự)")
		}
		if verifyRaw == "false" {
			add("GAS_TAP_KEY cần VERIFY_ONCHAIN=true: vòi phí giao dịch chỉ chạy khi có chuỗi thật")
		}
		if !GasTapChainAllowed(chainID) {
			add("GAS_TAP_KEY chỉ dùng được với CHAIN_ID 2 (Aptos testnet) hoặc 4 (chuỗi thử cục bộ), nhận %d", chainID)
		}
		if tapAmount <= 0 || tapPerAddr <= 0 || tapPerIP <= 0 || tapDaily <= 0 || tapFloor <= 0 {
			add("GAS_TAP_AMOUNT_OCTAS, GAS_TAP_PER_ADDR_DAY, GAS_TAP_PER_IP_DAY, GAS_TAP_DAILY_MAX, GAS_TAP_FLOOR_OCTAS phải là số nguyên dương")
		}
		if tapMin < GasTapMinBalanceFloor {
			add("GAS_TAP_MIN_BALANCE_OCTAS phải ≥ %d (ngưỡng đủ gas của giao diện), nhận %d", GasTapMinBalanceFloor, tapMin)
		}
	}

	limits := loadLimits(add)

	if len(errs) > 0 {
		return nil, fmt.Errorf("cấu hình môi trường không hợp lệ:\n%s", strings.Join(errs, "\n"))
	}

	origins := strings.Split(env("FRONTEND_ORIGIN", "http://localhost:5173"), ",")
	for i := range origins {
		origins[i] = strings.TrimSpace(origins[i])
	}

	c := &Config{
		Env:             nodeEnv,
		Port:            port,
		FrontendOrigin:  origins,
		DBHost:          env("DB_HOST", "localhost"),
		DBPort:          dbPort,
		DBName:          env("DB_NAME", "vnu_trust"),
		DBUser:          env("DB_USER", "vnu_trust"),
		DBPassword:      env("DB_PASSWORD", "vnu_trust"),
		DBPoolMax:       poolMax,
		DBSSLMode:       sslMode,
		JWTSecret:       secret,
		JWTExpiry:       expiry,
		ChainFullnode:   strings.TrimRight(env("CHAIN_FULLNODE", "https://api.testnet.aptoslabs.com/v1"), "/"),
		ChainID:         chainID,
		ContractAddress: contract,
		VerifyOnChain:   verifyRaw == "true",
		RateLimitPerMin: rateLimit,
		AuthRateLimit:   authRateLimit,
		TrustProxyHops:  proxyHops,
		IPFSProvider:    provider,
		PinataJWT:       pinata,
		IPFSGateway:     strings.TrimRight(env("IPFS_GATEWAY", "https://ipfs.io/ipfs"), "/"),
		PinataAPIURL:    strings.TrimRight(env("PINATA_API_URL", "https://api.pinata.cloud"), "/"),
		DIDMethod:       env("DID_METHOD", "did:vnu"),
	}

	c.Limits = limits
	c.InboxRetentionDays = inboxDays
	c.PurgeIntervalSec = purgeSec
	c.InboxUnclaimedTTLDays = unclaimedDays
	c.ChainWatchIntervalSec = watchSec
	c.ChainWatchGraceSec = watchGrace

	c.GasTapKey = GasTapSecret(tapKey)
	c.ChainAPIKey = ChainAPIKeySecret(strings.TrimSpace(env("CHAIN_API_KEY", "")))
	c.GasTapAmountOctas = int64(tapAmount)
	c.GasTapMinBalanceOctas = int64(tapMin)
	c.GasTapFloorOctas = int64(tapFloor)
	c.GasTapPerAddrDay = tapPerAddr
	c.GasTapPerIPDay = tapPerIP
	c.GasTapDailyMax = tapDaily

	// VERIFY_ONCHAIN=false bỏ qua xác minh giao dịch VÀ đọc quyền từ CSDL thay vì
	// chuỗi — ai gọi API cũng tự khai được vai trò. Chỉ dùng để phát triển/kiểm
	// thử; chạy thật với cờ này là mở toang hệ thống, nên chặn ngay lúc khởi động.
	if !c.VerifyOnChain && c.Env == "production" {
		return nil, fmt.Errorf("VERIFY_ONCHAIN=false không được phép khi NODE_ENV=production " +
			"— cờ này tắt toàn bộ kiểm chứng on-chain")
	}
	// Contract (từ 13/11/2026) chỉ nhận chuỗi DID dạng "did:vnu:…<địa chỉ>". Đặt
	// phương thức khác thì mọi register_did bị chuỗi từ chối sau khi người dùng
	// đã ghi danh xong — báo ngay lúc khởi động. Phải khớp backend TypeScript.
	if c.VerifyOnChain && c.DIDMethod != "did:vnu" {
		return nil, fmt.Errorf("DID_METHOD=%s — contract chỉ chấp nhận \"did:vnu\" khi VERIFY_ONCHAIN=true", c.DIDMethod)
	}
	return c, nil
}

// DSN dựng chuỗi kết nối qua net/url để mật khẩu có ký tự đặc biệt
// (@, /, :, %) không làm vỡ cú pháp URL.
func (c *Config) DSN() string {
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(c.DBUser, c.DBPassword),
		Host:   net.JoinHostPort(c.DBHost, strconv.Itoa(c.DBPort)),
		Path:   "/" + c.DBName,
	}
	q := url.Values{}
	q.Set("sslmode", c.DBSSLMode)
	q.Set("pool_max_conns", strconv.Itoa(c.DBPoolMax))
	u.RawQuery = q.Encode()
	return u.String()
}
