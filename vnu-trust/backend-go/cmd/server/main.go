// Lệnh server khởi động backend Go của VNU-Trust.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/config"
	"github.com/vnu-trust/backend-go/internal/db"
	"github.com/vnu-trust/backend-go/internal/handlers"
	"github.com/vnu-trust/backend-go/internal/middleware"
	"github.com/vnu-trust/backend-go/internal/services"
)

func main() {
	if err := run(); err != nil {
		slog.Error("khởi động thất bại", "err", err)
		os.Exit(1)
	}
}

func run() error {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	database, err := db.Open(ctx, cfg.DSN())
	if err != nil {
		return fmt.Errorf("mở kết nối Postgres: %w", err)
	}
	defer database.Close()
	if err := database.WaitReady(ctx, 20, 2*time.Second); err != nil {
		return fmt.Errorf("Postgres không sẵn sàng: %w", err)
	}

	chainClient := chain.New(cfg)
	// VERIFY_ONCHAIN=false: trả lời câu hỏi quyền/DID bằng chỉ mục CSDL để
	// chạy được khi chưa có chuỗi. Xem internal/chain/offline.go.
	chainClient.UseOfflineSource(database.Pool)

	if chainClient.Offline() {
		slog.Warn("CHẠY KHÔNG PHỤ THUỘC CHUỖI (VERIFY_ONCHAIN=false) — chỉ dùng để phát triển/kiểm thử")
	} else if h, err := chainClient.Health(ctx); err != nil {
		// Không chặn khởi động: các tuyến không phụ thuộc chuỗi vẫn chạy được.
		slog.Error("không kết nối được fullnode — các tính năng on-chain sẽ lỗi", "err", err)
	} else {
		slog.Info("đã kết nối fullnode", "chainId", h.ChainID,
			"ledgerVersion", h.LedgerVersion, "contract", cfg.ContractAddress)
	}

	store := services.NewStore(database)
	ipfs := services.NewIPFS(cfg, database.Pool)
	api := handlers.New(cfg, store, chainClient, ipfs)
	chainClient.ObserveRPC(api.Metrics.Chain) // đếm lời gọi fullnode cho trang giám sát

	// Vòi phí giao dịch: chỉ bật khi có GAS_TAP_KEY và qua các rào khởi động (config.Load đã chặn VERIFY_ONCHAIN=false,
	// chain id cấu hình ngoài {2, 4}, ngưỡng sai). Ở đây kiểm thêm chain id THẬT của fullnode: sai thì từ chối khởi động
	// thay vì để khoá vòi ký giao dịch trên chuỗi không lường trước.
	if cfg.GasTapKey != "" {
		tap, err := chain.NewTap(chainClient, cfg.GasTapKey.Reveal())
		if err != nil {
			return fmt.Errorf("vòi phí giao dịch: %w", err)
		}
		h, err := chainClient.Health(ctx)
		if err != nil {
			return fmt.Errorf("vòi phí giao dịch: không đọc được chain id của fullnode: %w", err)
		}
		if !config.GasTapChainAllowed(h.ChainID) || h.ChainID != cfg.ChainID {
			return fmt.Errorf("vòi phí giao dịch: fullnode báo chain id %d, cấu hình %d — vòi chỉ chạy trên chain id 2 hoặc 4",
				h.ChainID, cfg.ChainID)
		}
		// Ví vòi không được là root hiện hành: khoá vòi nằm trên máy chủ, root thì không.
		// Không đọc được root thì chỉ cảnh báo (chuỗi đã qua phép kiểm chain id ở trên).
		if root, err := chainClient.GetRootAdmin(ctx); err != nil {
			slog.Warn("vòi phí giao dịch: không đọc được root để đối chiếu", "err", err)
		} else if rn, err := chain.NormalizeAddress(root); err == nil && rn == tap.Address() {
			return fmt.Errorf("vòi phí giao dịch: ví vòi trùng root hiện hành")
		}
		api.Tap = tap
		slog.Info("vòi phí giao dịch đã bật", "amountOctas", cfg.GasTapAmountOctas,
			"minBalanceOctas", cfg.GasTapMinBalanceOctas, "dailyMax", cfg.GasTapDailyMax)
	}

	// Lưới IP. Không đặt RATE_LIMIT_BURST thì giữ tỉ lệ bùng phát 5:1, để đổi
	// RATE_LIMIT_PER_MIN không vô tình nới luôn mức bùng phát.
	burst := cfg.RateLimitPerMin / 5
	if b := cfg.Limits.RateLimitBurst; b > 0 {
		burst = b
	}
	if burst < 1 {
		burst = 1
	}
	limiter := middleware.NewRateLimiter(cfg.RateLimitPerMin, burst)
	limiter.TrustProxyHops = cfg.TrustProxyHops
	limiter.MaxVisitors = cfg.Limits.RateLimitMaxVisitors
	middleware.ClientIPHeader = cfg.Limits.ClientIPHeader
	if cfg.TrustProxyHops > 0 {
		limiter.DiagMax = cfg.Limits.ProxyDiagMaxLines
	}
	var walletLimiter *middleware.RateLimiter
	if w := cfg.Limits.Wallet; w.PerMin > 0 {
		walletLimiter = middleware.NewRateLimiter(w.PerMin, max(min(w.Burst, w.PerMin), 1))
		walletLimiter.MaxVisitors = cfg.Limits.RateLimitMaxVisitors
	}
	// Bộ đếm số đo đứng ngoài hai bộ hạn mức để tính cả yêu cầu bị chặn.
	handler := middleware.SecurityHeaders(
		middleware.CORS(cfg.FrontendOrigin,
			api.Metrics.Wrap(cfg.JWTSecret, middleware.Logger(middleware.WalletLimit(walletLimiter, cfg.JWTSecret,
				limiter.Wrap(api.InvalidateRostersOnWrite(api.Routes())))))))

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Dọn challenge hết hạn định kỳ để bảng không phình vô hạn.
	go func() {
		t := time.NewTicker(time.Duration(cfg.PurgeIntervalSec) * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := store.PurgeExpiredChallenges(ctx); err != nil {
					slog.Warn("dọn challenge lỗi", "err", err)
				} else if n > 0 {
					slog.Info("đã dọn challenge hết hạn", "số", n)
				}
				// C4: blob chia sẻ quá hạn bị xoá khỏi máy chủ.
				if n, err := store.PurgeExpiredShareBlobs(ctx); err != nil {
					slog.Warn("dọn blob chia sẻ lỗi", "err", err)
				} else if n > 0 {
					slog.Info("đã dọn blob chia sẻ hết hạn", "số", n)
				}
				// GĐ4 (D3): phong bì hộp thư quá hạn giữ hộ (purge_after < now()) bị xoá.
				if n, err := store.PurgeExpiredEnvelopes(ctx); err != nil {
					slog.Warn("dọn phong bì hộp thư lỗi", "err", err)
				} else if n > 0 {
					slog.Info("đã dọn phong bì hộp thư quá hạn", "số", n)
				}
				// Ghép mã sinh viên với ví: hộp đã qua cả ân hạn đọc.
				if n, err := store.PurgeExpiredPairBoxes(ctx); err != nil {
					slog.Warn("dọn hộp ghép mã sinh viên lỗi", "err", err)
				} else if n > 0 {
					slog.Info("đã dọn hộp ghép mã sinh viên quá hạn", "số", n)
				}
				// Vòi phí giao dịch: sổ cấp quá 7 ngày (hạn mức chỉ tính trong ngày).
				if n, err := store.PurgeOldGasDrips(ctx, 7); err != nil {
					slog.Warn("dọn sổ vòi phí giao dịch lỗi", "err", err)
				} else if n > 0 {
					slog.Info("đã dọn sổ vòi phí giao dịch quá hạn", "số", n)
				}
				// Số đo vận hành giữ 30 ngày; chưa áp migration thì không có gì để dọn.
				if n, err := store.PurgeOldMetrics(ctx, 30); err != nil && !services.IsUndefinedTable(err) {
					slog.Warn("dọn số đo vận hành lỗi", "err", err)
				} else if n > 0 {
					slog.Info("đã dọn số đo vận hành quá hạn", "số", n)
				}
				// Phong bì chưa ai nhận quá INBOX_UNCLAIMED_TTL_DAYS ngày (0 = tắt).
				if cfg.InboxUnclaimedTTLDays > 0 {
					if n, err := store.PurgeUnclaimedEnvelopes(ctx, cfg.InboxUnclaimedTTLDays); err != nil {
						slog.Warn("dọn phong bì chưa nhận lỗi", "err", err)
					} else if n > 0 {
						slog.Info("đã dọn phong bì chưa nhận quá hạn", "số", n)
					}
				}
			}
		}
	}()

	// Hộp trả lời yêu cầu xác minh sống tối đa một giờ và chứa bản mã tới 256 KiB: dọn mỗi phút, không theo chu kỳ chung.
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := store.PurgeExpiredVPRequests(ctx); err != nil {
					slog.Warn("dọn yêu cầu xác minh lỗi", "err", err)
				} else if n > 0 {
					slog.Info("đã dọn yêu cầu xác minh hết hạn", "số", n)
				}
			}
		}
	}()

	// Dò lô lạ trên chuỗi: tự tắt khi VERIFY_ONCHAIN=false hoặc CHAIN_WATCH_INTERVAL_SEC=0.
	go api.RunChainWatch(ctx)

	// Ghi số đo vận hành xuống CSDL mỗi 5 phút; lần cuối ghi sau khi máy chủ đã ngừng nhận yêu cầu.
	go api.RunMetrics(ctx)

	errCh := make(chan error, 1)
	go func() {
		slog.Info("VNU-Trust backend (Go) đang chạy", "url", fmt.Sprintf("http://localhost:%d", cfg.Port))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		slog.Info("nhận tín hiệu dừng, đang tắt...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		api.FlushMetrics()
		return err
	}
}
