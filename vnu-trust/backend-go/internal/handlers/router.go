package handlers

import (
	"context"
	"net/http"

	"github.com/vnu-trust/backend-go/internal/httpx"
	"github.com/vnu-trust/backend-go/internal/middleware"
)

// Routes dựng bộ định tuyến bằng http.ServeMux của thư viện chuẩn (Go 1.22+
// đã hỗ trợ mẫu có phương thức và tham số đường dẫn, nên không cần thư viện ngoài).
func (a *API) Routes() http.Handler {
	mux := http.NewServeMux()
	secret := a.Cfg.JWTSecret

	lim := a.Cfg.Limits
	// Tuyến xác thực: xô IP riêng (rộng vì cả trường có thể chung IP) thêm xô theo địa chỉ ví của
	// challenge (auth.go), để chặn việc dò địa chỉ và thử chữ ký hàng loạt.
	authBurst := a.Cfg.AuthRateLimit
	if b := lim.AuthRateBurst; b > 0 && b < authBurst {
		authBurst = b
	}
	authLimiter := middleware.NewRateLimiter(a.Cfg.AuthRateLimit, authBurst)
	a.challengeLimit = a.newLimiter(lim.AuthAddr)
	authLimiter.TrustProxyHops = a.Cfg.TrustProxyHops
	authLimiter.MaxVisitors = a.Cfg.Limits.RateLimitMaxVisitors
	limited := func(h httpx.Handler) http.Handler { return authLimiter.Wrap(h) }

	// Tuyến công khai phải đọc chuỗi và tuyến ghi danh có hạn mức riêng (limits.go).
	chainGate := a.newRouteGate(lim.PublicChainRatePerMin, lim.PublicChainBurst, lim.PublicChainTotalPerMin,
		"Hệ thống đang bận, thử lại sau").totalBurst(lim.PublicChainTotalBurst).
		limitSlots(lim.PublicChainConcurrency, lim.PublicChainQueue)
	public := chainGate.wrap
	const msgRegisterBusy = "Hệ thống đang nhận quá nhiều đăng ký, thử lại sau"
	registerBurst := lim.RegisterBurst
	if registerBurst <= 0 || registerBurst > lim.RegisterRatePerMin {
		registerBurst = lim.RegisterRatePerMin
	}
	registerGate := a.newRouteGate(lim.RegisterRatePerMin, registerBurst, lim.RegisterTotalPerMin, msgRegisterBusy)

	// Xô theo tuyến, bọc ngoài cả xác thực. Tuyến đọc rẻ chỉ chịu lớp nền (main.go).
	perWallet := func(rl *middleware.RateLimiter) func(http.Handler) http.Handler {
		return func(h http.Handler) http.Handler { return limitBy(rl, a.walletKey, h) }
	}
	perIP := func(rl *middleware.RateLimiter) func(http.Handler) http.Handler {
		return func(h http.Handler) http.Handler { return limitBy(rl, a.ipKey, h) }
	}
	ipfsRead := perIP(a.newLimiter(lim.IPFSRead))
	answer := perIP(a.newLimiter(lim.Answer))
	shareVerify := perIP(a.newLimiter(lim.ShareVerify))
	boxRead := a.newLimiter(lim.BoxRead)
	boxCreate := perWallet(a.newLimiter(lim.BoxCreate))
	pin := perWallet(a.newLimiter(lim.Pin))
	presentation := perWallet(a.newLimiter(lim.Presentation))
	record := perWallet(a.newLimiter(lim.VerifyRecord))
	write := perWallet(a.newLimiter(lim.Write))
	items := perWallet(a.newLimiter(lim.Items))

	roleOf := func(ctx context.Context, address string) (string, error) {
		e, err := a.Store.EntityByAddress(ctx, address)
		if err != nil || e == nil {
			return "", err
		}
		return e.Role, nil
	}
	keyOf := func(ctx context.Context, address string) (string, error) {
		if a.Store == nil { // bài kiểm đơn vị của phép kiểm đầu vào
			return "", nil
		}
		e, err := a.Store.EntityByAddress(ctx, address)
		if err != nil || e == nil {
			return "", err
		}
		return e.PublicKeyHex, nil
	}
	authed := func(h httpx.Handler) httpx.Handler { return middleware.RequireAuthOnChain(secret, keyOf, a.Chain, h) }
	role := func(h httpx.Handler, roles ...string) httpx.Handler {
		return middleware.RequireAuthOnChain(secret, keyOf, a.Chain, middleware.RequireRole(roleOf, h, roles...))
	}
	// onchain kiểm quyền THẬT trên chuỗi; có roles thì còn đòi vai trò chỉ mục (tuyến issuer). Tuyến của
	// quản trị viên/hội đồng KHÔNG đòi vai trò chỉ mục: thành viên hội đồng không có hàng nào mang vai trò root.
	onchain := func(h httpx.Handler, kind string, roles ...string) httpx.Handler {
		inner := middleware.RequireOnChainRole(a.Chain, kind, h)
		if len(roles) > 0 {
			inner = middleware.RequireRole(roleOf, inner, roles...)
		}
		return middleware.RequireAuthOnChain(secret, keyOf, a.Chain, inner)
	}
	// staff: quản trị viên đang hoạt động hoặc thành viên hội đồng; council: chỉ thành viên hội đồng (việc của root).
	staff := func(h httpx.Handler) httpx.Handler { return onchain(h, middleware.KindStaff) }
	council := func(h httpx.Handler) httpx.Handler { return onchain(h, middleware.KindCouncil) }

	// Tuyến chia sẻ phía bên xác minh: đặt Cache-Control trước khi handler ghi, nên lỗi cũng có.
	noStore := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			h.ServeHTTP(w, r)
		})
	}

	// --- Công khai ---
	// /health cho hạ tầng, /api/health cho giao diện vì proxy của frontend chỉ
	// chuyển tiếp các đường dẫn dưới /api.
	mux.Handle("GET /health", httpx.Handler(a.Health))
	mux.Handle("GET /api/health", httpx.Handler(a.Health))
	mux.Handle("GET /api/stats", httpx.Handler(a.Stats))
	mux.Handle("GET /api/lookup", public(a.Lookup))
	// Gói v2: danh sách trạng thái công khai (W3C Bitstring Status List), trả THẲNG tài liệu.
	mux.Handle("GET /api/status/{issuer}/{purpose}", public(a.StatusList))
	mux.Handle("GET /api/did/resolve", public(a.ResolveDIDHandler))
	mux.Handle("GET /api/ipfs/{cid}", ipfsRead(httpx.Handler(a.GetIPFS)))
	mux.Handle("GET /api/approvals/{cid}", ipfsRead(httpx.Handler(a.GetApproval)))
	mux.Handle("GET /api/did/by-address/{address}", public(a.ResolveDIDByAddressHandler))
	mux.Handle("GET /api/issuers/{address}/majors", httpx.Handler(a.IssuerMajorsList))
	mux.Handle("GET /api/catalog/classifications", httpx.Handler(a.Classifications))
	mux.Handle("POST /api/entities/register", registerGate.wrap(
		dailyTotal(&a.registerQuota, lim.RegisterDailyTotal, msgRegisterBusy, a.RegisterEntity)))
	mux.Handle("GET /api/entities/by-address/{address}", httpx.Handler(a.EntityByAddressPublic))
	mux.Handle("POST /api/entities/by-address", httpx.Handler(a.EntitiesByAddressPublic))
	mux.Handle("POST /api/auth/challenge", limited(a.AuthChallenge))
	mux.Handle("POST /api/auth/verify", limited(a.AuthVerify))
	mux.Handle("GET /api/verify/share/{token}", noStore(httpx.Handler(a.OpenShare)))
	mux.Handle("POST /api/verify/share/{token}", noStore(shareVerify(httpx.Handler(a.VerifyShare))))
	// GĐ4 (D3): hộp thư mù — KHÔNG đăng nhập; chỉ nhận thẻ (tag) và bí mật ack, không nhận danh tính.
	mux.Handle("GET /api/inbox/scan", httpx.Handler(a.InboxScan))
	mux.Handle("GET /api/inbox/marks", httpx.Handler(a.InboxMarks))
	// Vòng 89 (S1): bỏ GET /api/inbox/{tag} (ai biết thẻ cũng đọc được meta); mở/xác nhận theo lô, khoá bằng ackSecret.
	mux.Handle("POST /api/inbox/open-batch", httpx.Handler(a.InboxOpenBatch))
	mux.Handle("POST /api/inbox/ack-batch", httpx.Handler(a.InboxAckBatch))
	mux.Handle("POST /api/inbox/{tag}/ack", httpx.Handler(a.InboxAck))
	// Yêu cầu xác minh: tạo hộp trả lời cần đăng nhập; nộp một lần và đọc-xong-xoá thì không.
	mux.Handle("POST "+vpRequestsPath, boxCreate(noStore(authed(a.CreateVPRequest))))
	mux.Handle("POST "+vpRequestsPath+"/{id}/answer", noStore(answer(httpx.Handler(a.AnswerVPRequest))))
	mux.Handle("POST "+vpRequestsPath+"/{id}/read",
		noStore(limitBy(boxRead, a.boxKey("vp:"), httpx.Handler(a.ReadVPRequest))))
	// Ghép mã sinh viên với ví: mở đợt cần đơn vị cấp đang hoạt động trên chuỗi; nộp, đọc và đóng hộp thì không đăng nhập
	// (người học không lộ danh tính, đơn vị cấp chứng minh bằng bí mật đọc của đợt).
	mux.Handle("POST /api/issuer/pairings", boxCreate(noStore(onchain(a.CreatePairing, "issuer", "issuer"))))
	mux.Handle("POST "+pairingsPath+"/{id}/answer", noStore(answer(httpx.Handler(a.AnswerPairing))))
	mux.Handle("POST "+pairingsPath+"/{id}/read",
		noStore(limitBy(boxRead, a.boxKey("pair:"), httpx.Handler(a.ReadPairing))))
	mux.Handle("POST "+pairingsPath+"/{id}/close", noStore(httpx.Handler(a.ClosePairing)))

	// --- Cần đăng nhập ---
	mux.Handle("GET /api/auth/me", authed(a.AuthMe))
	mux.Handle("POST /api/ipfs/pin", pin(authed(a.PinIPFS)))
	mux.Handle("POST /api/did/save", write(authed(a.SaveDID)))
	mux.Handle("POST /api/did/update", write(authed(a.UpdateDID)))
	mux.Handle("POST /api/did/self-status", write(authed(a.SelfDIDStatus)))
	// Vòi phí giao dịch: người nhận luôn là chính người đăng nhập, không nhận tham số nào.
	mux.Handle("POST /api/gas/drip", noStore(authed(a.GasDrip)))

	// --- Issuer ---
	mux.Handle("GET /api/issuer/stats", role(a.IssuerStats, "issuer"))
	mux.Handle("GET /api/issuer/credentials", role(a.IssuerCredentials, "issuer"))
	mux.Handle("GET /api/issuer/batches", role(a.IssuerBatches, "issuer"))
	// Lô lạ của chính đơn vị và các gốc đã có trong chỉ mục (chỉ đọc CSDL).
	mux.Handle("GET /api/issuer/chain-alerts", role(a.IssuerChainAlerts, "issuer"))
	mux.Handle("GET /api/issuer/credentials/{vcId}", role(a.IssuerCredential, "issuer"))
	mux.Handle("GET /api/issuer/credentials/{vcId}/envelope", role(a.IssuerEnvelope, "issuer"))
	// Danh mục ngành: thay toàn bộ; đơn vị phải đang hoạt động trên chuỗi.
	mux.Handle("PUT /api/issuer/majors", onchain(a.PutIssuerMajors, "issuer", "issuer"))
	// Chỉ số tự do kế tiếp của đơn vị (next_index; offline từ vc_batches).
	mux.Handle("GET /api/issuer/status-list/next", role(a.IssuerStatusNext, "issuer"))
	// Bản dải bit trạng thái do đơn vị cấp ký; quyền trên chuỗi kiểm trong handler, sau các phép kiểm rẻ.
	mux.Handle("GET /api/issuer/status-list/signed", role(a.SignedStatusState, "issuer"))
	mux.Handle("POST /api/issuer/status-list/signed", role(a.PublishSignedStatus, "issuer"))
	// Cấp lô = đăng ký lô (neo gốc Merkle) rồi tải phong bì theo phần; /items/check là kiểm khô của tải
	// (cùng middleware như tuyến thật, chạy các phép kiểm trước khi ghi).
	mux.Handle("POST /api/issuer/batches", write(onchain(a.RegisterBatch, "issuer", "issuer")))
	// /batches/check: kiểm khô TIỀN NEO (dải, mặt nạ, chỉ số kế tiếp, gốc, từng mục); không ghi, không chuỗi.
	mux.Handle("POST /api/issuer/batches/check", onchain(a.CheckBatch, "issuer", "issuer"))
	mux.Handle("POST /api/issuer/batches/{root}/items", items(onchain(a.UploadBatchItems, "issuer", "issuer")))
	mux.Handle("POST /api/issuer/batches/{root}/items/check", onchain(a.CheckBatchItems, "issuer", "issuer"))
	mux.Handle("POST /api/issuer/credentials/{vcId}/reissue/check",
		onchain(a.CheckReissueCredential, "issuer", "issuer"))
	mux.Handle("POST /api/issuer/credentials/{vcId}/revoke", role(a.ChangeVCStatus("revoked"), "issuer"))
	mux.Handle("POST /api/issuer/credentials/{vcId}/suspend", role(a.ChangeVCStatus("suspended"), "issuer"))
	// C3: cấp lại; P4.2: ví mới của holder; C2: issuer cha xem xét VC của sub-issuer.
	mux.Handle("POST /api/issuer/credentials/{vcId}/reissue", write(onchain(a.ReissueCredential, "issuer", "issuer")))
	mux.Handle("GET /api/issuer/holders/{address}/migration", onchain(a.IssuerHolderMigration, "issuer", "issuer"))
	mux.Handle("GET /api/issuer/review/{address}/credentials", role(a.ParentReviewCredentials, "issuer"))
	mux.Handle("POST /api/issuer/review/batch", role(a.ParentBatch, "issuer"))
	// Uỷ quyền: issuer có bit VC_DELEGATION cấp và quản lý sub-issuer.
	mux.Handle("GET /api/issuer/delegation", role(a.IssuerDelegation, "issuer"))
	mux.Handle("POST /api/issuer/sub-issuers", role(a.ApproveSubIssuer, "issuer"))
	mux.Handle("POST /api/issuer/sub-issuers/{address}/status", role(a.SubIssuerStatus, "issuer"))
	mux.Handle("POST /api/issuer/sub-issuers/{address}/renew", role(a.SubIssuerRenew, "issuer"))

	// --- Holder ---
	// GĐ4 (D3): /holder/credentials* đã bỏ (rơi vào tuyến 404 cuối); holder đọc văn bằng qua hộp thư.
	// S3 (DESIGN_ROLE_UNIFY): mọi tài khoản đã đăng nhập đều dùng được.
	mux.Handle("GET /api/holder/presentations", authed(a.HolderPresentations))
	mux.Handle("POST /api/holder/presentations", presentation(authed(a.CreatePresentation)))
	mux.Handle("GET /api/holder/shares", authed(a.HolderShares))
	mux.Handle("DELETE /api/holder/shares/{token}", authed(a.RevokeShare))

	// --- Xác minh (mọi tài khoản đã đăng nhập; lịch sử chỉ của chính mình) ---
	mux.Handle("POST /api/verify/share/{token}/record", noStore(shareVerify(record(authed(a.VerifyAndRecord)))))
	mux.Handle("GET /api/verify/history", authed(a.VerifyHistory))

	// --- Admin ---
	// V1: MỌI tuyến admin đối chiếu quyền trên chuỗi (không riêng tuyến ghi) —
	// admin bị thu hồi ngoài ứng dụng không được đọc tiếp nhật ký và văn bằng.
	// Gói v3: quyền là kind "staff" (quản trị viên đang hoạt động hoặc thành viên hội đồng) hay "council"
	// (việc của root), đọc từ chuỗi qua cùng đệm get_identity; không dựa vai trò chỉ mục.
	mux.Handle("GET /api/admin/overview", staff(a.AdminOverview))
	mux.Handle("GET /api/admin/analytics", staff(a.AdminAnalytics))
	mux.Handle("GET /api/admin/issuers", staff(a.AdminIssuers()))
	// Vòng 140: danh sách quản trị viên chỉ hội đồng xem (admin không thao tác được lên admin khác).
	mux.Handle("GET /api/admin/admins", council(a.AdminAdmins()))
	// Danh sách đọc từ chuỗi, lọc theo trạng thái; kind=admins chỉ hội đồng (kiểm trong handler).
	mux.Handle("GET /api/admin/roster/{kind}", staff(a.AdminRoster))
	mux.Handle("GET /api/admin/check/{address}", staff(a.AdminCheckAddress))
	mux.Handle("GET /api/admin/credentials/{vcId}", staff(a.AdminCredential))
	mux.Handle("POST /api/admin/credentials/{vcId}/revoke", staff(a.ChangeVCStatus("revoked")))
	mux.Handle("POST /api/admin/credentials/{vcId}/suspend", staff(a.ChangeVCStatus("suspended")))
	// Tạm ngưng/mở lại DID: quản trị viên hoặc hội đồng; thu hồi DID chỉ hội đồng (kiểm trong handler).
	mux.Handle("POST /api/admin/dids/{address}/status", staff(a.AdminDIDStatus))
	mux.Handle("POST /api/admin/credentials/{vcId}/reinstate", staff(a.ChangeVCStatus("active")))
	mux.Handle("GET /api/admin/audit", staff(a.AdminAudit))
	// Tình trạng ví vòi phí giao dịch (địa chỉ để nạp thêm, số dư, số lần cấp hôm nay).
	mux.Handle("GET /api/admin/gas-tap", staff(a.AdminGasTap))
	// Số liệu giám sát: chỉ con số gộp, không cho trình duyệt hay proxy đệm.
	mux.Handle("GET /api/admin/metrics", noStore(staff(a.AdminMetrics)))
	// GĐ5 (E2, E3): đối soát chỉ mục ↔ chuỗi và kiểm chuỗi băm nhật ký — chỉ đọc.
	mux.Handle("GET /api/admin/audit/verify", staff(a.AdminAuditVerify))
	mux.Handle("GET /api/admin/reconcile", staff(a.AdminReconcile))
	// Chiều ngược của đối soát: lô có trên chuỗi mà chỉ mục không có (kết quả quét nền, chỉ đọc CSDL).
	mux.Handle("GET /api/admin/chain-alerts", staff(a.AdminChainAlerts))
	// C2/C3/P4.2 (nâng cấp 13/11): xem xét theo lô, nối liên kết cấp lại, chuyển ví.
	mux.Handle("GET /api/admin/issuers/{address}/credentials", staff(a.AdminIssuerCredentials))
	mux.Handle("GET /api/admin/issuers/{address}/batches", staff(a.AdminIssuerBatches))
	mux.Handle("POST /api/admin/credentials/batch", staff(a.AdminBatch))
	// Thu hồi cả lô (revoke_root): chỉ root, tức hội đồng.
	mux.Handle("POST /api/admin/batches/{root}/revoke", council(a.AdminRevokeRoot))
	mux.Handle("POST /api/admin/identity-migrations", staff(a.AdminRecordMigration))
	mux.Handle("GET /api/admin/identity-migrations/{address}", staff(a.AdminMigration))

	// --- Quản trị quyền hạn trên chuỗi ---
	// Đường dẫn phải khớp từng ký tự với backend TypeScript
	// (backend/src/routes/admin.routes.ts), nếu không bộ chọn backend ở thanh
	// trên sẽ đổi được máy chủ mà màn hình lại gãy.
	mux.Handle("GET /api/admin/authority/root", staff(a.AuthorityRoot))
	mux.Handle("GET /api/admin/authority/role/{address}", staff(a.AuthorityRole))
	mux.Handle("POST /api/admin/authority/admins", council(a.AuthorityGrantAdmin))
	// suspended: quản trị viên hoặc hội đồng; active, revoked: chỉ hội đồng (kiểm trong handler). Thay /revoke cũ.
	mux.Handle("POST /api/admin/authority/admins/{address}/status", staff(a.AuthorityAdminStatus))
	// Cấp bit uỷ quyền chỉ hội đồng (kiểm trong handler).
	mux.Handle("POST /api/admin/authority/issuers", staff(a.AuthorityApproveIssuer))
	mux.Handle("POST /api/admin/authority/issuers/{address}/status", staff(a.AuthorityIssuerStatus))
	mux.Handle("POST /api/admin/authority/issuers/{address}/renew", staff(a.AuthorityIssuerRenew))
	mux.Handle("POST /api/admin/authority/root/propose", council(a.AuthorityProposeRoot))
	mux.Handle("POST /api/admin/authority/root/cancel", council(a.AuthorityCancelRootTransfer))

	// Tuyến nhận quyền root KHÔNG chặn theo vai trò: người được đề cử lúc này
	// vẫn chưa phải root trong CSDL. Xem chú thích ở AuthorityAcceptRoot.
	mux.Handle("GET /api/authority/root", authed(a.AuthorityRoot))
	mux.Handle("POST /api/authority/root/accept", authed(a.AuthorityAcceptRoot))

	// Tuyến không khớp -> 404 theo đúng định dạng phong bì JSON.
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpx.Fail(w, http.StatusNotFound, "Không có tuyến "+r.Method+" "+r.URL.Path)
	}))

	return mux
}
