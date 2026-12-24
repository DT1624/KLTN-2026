package config

import "strings"

// Limits là các trần chống gọi spam và cạn tài nguyên. Giá trị 0 = tắt trần đó (bài kiểm đơn vị dựng
// Config rỗng nên mặc định không có trần); Load đặt mặc định an toàn cho dịch vụ chạy thật.
type Limits struct {
	// Ghim IPFS.
	PinMaxBytes       int
	PinDailyPerWallet int
	PinDailyTotal     int
	// Đệm và đọc cổng IPFS (riêng nhóm này 0 = lấy mặc định của services.IPFS, trừ đồng thời: 0 = không trần).
	IPFSCacheMaxBytes      int
	IPFSCacheMaxEntries    int
	IPFSFetchMaxBytes      int
	IPFSGatewayConcurrency int
	// Chia sẻ, kết quả xác minh, hộp trả lời yêu cầu xác minh.
	ShareMaxActivePerWallet int
	ShareMaxTotalBytes      int
	VerifyRecordDailyPerWal int
	VPRequestMaxOpenTotal   int
	VPRequestMaxTotalBytes  int
	PublicChainRatePerMin   int
	PublicChainBurst        int
	PublicChainTotalPerMin  int
	PublicChainConcurrency  int
	PublicChainQueue        int
	ChainCacheMaxEntries    int
	StatusCacheMaxEntries   int
	RateLimitMaxVisitors    int
	RegisterRatePerMin      int
	RegisterTotalPerMin     int
	ProxyDiagMaxLines       int
	ClientIPHeader          string

	// Lớp nền: xô theo ví cho yêu cầu có token hợp lệ; RateLimitBurst 0 = RATE_LIMIT_PER_MIN/5.
	RateLimitBurst int
	Wallet         Rate
	// Xô theo tuyến (handlers/router.go).
	AuthRateBurst         int
	AuthAddr              Rate
	IPFSRead              Rate
	BoxRead               Rate
	BoxCreate             Rate
	Answer                Rate
	Pin                   Rate
	Presentation          Rate
	ShareVerify           Rate
	VerifyRecord          Rate
	Write                 Rate
	Items                 Rate
	GasDrip               Rate
	GasDripIP             Rate
	PublicChainTotalBurst int
	RegisterBurst         int
	RegisterDailyTotal    int
	// AuthorityRootCacheSec: đệm hiển thị GET authority/root (không dùng cho phép kiểm quyền).
	AuthorityRootCacheSec int
	// Vòi phí giao dịch: số giao dịch bay cùng lúc và hàng đợi (0 = mặc định của chain.Tap).
	TapMaxInflight int
	TapMaxQueue    int
}

// Rate là một hạn mức: số lượt mỗi phút và mức bùng phát (PerMin 0 = tắt).
type Rate struct{ PerMin, Burst int }

// loadLimits đọc các trần; mọi giá trị là số nguyên không âm.
func loadLimits(add func(string, ...any)) Limits {
	n := func(key string, def int) int {
		v, err := envInt(key, def)
		if err != nil || v < 0 {
			add("%s phải là số nguyên không âm (0 = tắt)", key)
		}
		return v
	}
	rt := func(name string, perMin, burst int) Rate {
		return Rate{PerMin: n(name+"_RATE_PER_MIN", perMin), Burst: n(name+"_BURST", burst)}
	}
	return Limits{
		RateLimitBurst:        n("RATE_LIMIT_BURST", 0),
		Wallet:                rt("WALLET", 120, 40),
		AuthRateBurst:         n("AUTH_RATE_BURST", 600),
		AuthAddr:              rt("AUTH_ADDR", 10, 6),
		IPFSRead:              rt("IPFS_READ", 600, 150),
		BoxRead:               rt("BOX_READ", 30, 10),
		BoxCreate:             rt("BOX_CREATE", 10, 5),
		Answer:                rt("ANSWER", 1200, 300),
		Pin:                   rt("PIN", 10, 5),
		Presentation:          rt("PRESENTATION", 10, 5),
		ShareVerify:           rt("SHARE_VERIFY", 60, 20),
		VerifyRecord:          rt("VERIFY_RECORD", 20, 10),
		Write:                 rt("WRITE", 30, 20),
		Items:                 rt("ITEMS", 60, 30),
		GasDrip:               rt("GAS_DRIP", 3, 2),
		GasDripIP:             rt("GAS_DRIP_IP", 120, 40),
		PublicChainTotalBurst: n("PUBLIC_CHAIN_TOTAL_BURST", 400),
		RegisterBurst:         n("REGISTER_BURST", 100),
		RegisterDailyTotal:    n("REGISTER_DAILY_TOTAL", 5000),
		AuthorityRootCacheSec: n("AUTHORITY_ROOT_CACHE_SEC", 30),
		TapMaxInflight:        n("GAS_TAP_MAX_INFLIGHT", 20),
		TapMaxQueue:           n("GAS_TAP_QUEUE", 100),

		PinMaxBytes:             n("PIN_MAX_BYTES", 32<<10),
		PinDailyPerWallet:       n("PIN_DAILY_PER_WALLET", 60),
		PinDailyTotal:           n("PIN_DAILY_TOTAL", 3000),
		IPFSCacheMaxBytes:       n("IPFS_CACHE_MAX_BYTES", 16<<20),
		IPFSCacheMaxEntries:     n("IPFS_CACHE_MAX_ENTRIES", 1000),
		IPFSFetchMaxBytes:       n("IPFS_FETCH_MAX_BYTES", 256<<10),
		IPFSGatewayConcurrency:  n("IPFS_GATEWAY_CONCURRENCY", 4),
		ShareMaxActivePerWallet: n("SHARE_MAX_ACTIVE_PER_WALLET", 50),
		ShareMaxTotalBytes:      n("SHARE_MAX_TOTAL_BYTES", 200<<20),
		VerifyRecordDailyPerWal: n("VERIFY_RECORD_DAILY_PER_WALLET", 200),
		VPRequestMaxOpenTotal:   n("VP_REQUEST_MAX_OPEN_TOTAL", 2000),
		VPRequestMaxTotalBytes:  n("VP_REQUEST_MAX_TOTAL_BYTES", 100<<20),
		PublicChainRatePerMin:   n("PUBLIC_CHAIN_RATE_PER_MIN", 900),
		PublicChainBurst:        n("PUBLIC_CHAIN_BURST", 200),
		PublicChainTotalPerMin:  n("PUBLIC_CHAIN_TOTAL_PER_MIN", 1800),
		PublicChainConcurrency:  n("PUBLIC_CHAIN_CONCURRENCY", 3),
		PublicChainQueue:        n("PUBLIC_CHAIN_QUEUE", 200),
		ChainCacheMaxEntries:    n("CHAIN_CACHE_MAX_ENTRIES", 10000),
		StatusCacheMaxEntries:   n("STATUS_CACHE_MAX_ENTRIES", 1000),
		RateLimitMaxVisitors:    n("RATE_LIMIT_MAX_VISITORS", 50000),
		RegisterRatePerMin:      n("REGISTER_RATE_PER_MIN", 300),
		RegisterTotalPerMin:     n("REGISTER_TOTAL_PER_MIN", 600),
		ProxyDiagMaxLines:       n("PROXY_DIAG_MAX_LINES", 30),
		ClientIPHeader:          strings.TrimSpace(env("CLIENT_IP_HEADER", "")),
	}
}
