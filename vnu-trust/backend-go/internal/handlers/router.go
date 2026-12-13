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

	// Tuyến xác thực bị giới hạn chặt hơn nhiều so với giới hạn chung, để chặn
	// việc dò địa chỉ và thử chữ ký hàng loạt. Phải khớp backend TypeScript:
	// 20 yêu cầu mỗi phút cho mỗi địa chỉ IP.
	authLimiter := middleware.NewRateLimiter(a.Cfg.AuthRateLimit, a.Cfg.AuthRateLimit)
	authLimiter.TrustProxyHops = a.Cfg.TrustProxyHops
	limited := func(h httpx.Handler) http.Handler { return authLimiter.Wrap(h) }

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
	authed := func(h httpx.Handler) httpx.Handler { return middleware.RequireAuth(secret, keyOf, h) }
	role := func(h httpx.Handler, roles ...string) httpx.Handler {
		return middleware.RequireAuth(secret, keyOf, middleware.RequireRole(roleOf, h, roles...))
	}
	onchain := func(h httpx.Handler, kind string, roles ...string) httpx.Handler {
		return middleware.RequireAuth(secret, keyOf,
			middleware.RequireRole(roleOf, middleware.RequireOnChainRole(a.Chain, kind, h), roles...))
	}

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
	mux.Handle("GET /api/lookup", httpx.Handler(a.Lookup))
	// Gói v2: danh sách trạng thái công khai (W3C Bitstring Status List), trả THẲNG tài liệu.
	mux.Handle("GET /api/status/{issuer}/{purpose}", httpx.Handler(a.StatusList))
	mux.Handle("GET /api/did/resolve", httpx.Handler(a.ResolveDIDHandler))
	mux.Handle("GET /api/ipfs/{cid}", httpx.Handler(a.GetIPFS))
	mux.Handle("GET /api/approvals/{cid}", httpx.Handler(a.GetApproval))
	mux.Handle("GET /api/did/by-address/{address}", httpx.Handler(a.ResolveDIDByAddressHandler))
	mux.Handle("POST /api/entities/register", httpx.Handler(a.RegisterEntity))
	mux.Handle("GET /api/entities/by-address/{address}", httpx.Handler(a.EntityByAddressPublic))
	mux.Handle("POST /api/auth/challenge", limited(a.AuthChallenge))
	mux.Handle("POST /api/auth/verify", limited(a.AuthVerify))
	mux.Handle("GET /api/verify/share/{token}", noStore(httpx.Handler(a.OpenShare)))
	mux.Handle("POST /api/verify/share/{token}", noStore(httpx.Handler(a.VerifyShare)))
	// GĐ4 (D3): hộp thư mù — KHÔNG đăng nhập; chỉ nhận thẻ (tag) và bí mật ack, không nhận danh tính.
	mux.Handle("GET /api/inbox/scan", httpx.Handler(a.InboxScan))
	mux.Handle("GET /api/inbox/marks", httpx.Handler(a.InboxMarks))
	// Vòng 89 (S1): bỏ GET /api/inbox/{tag} (ai biết thẻ cũng đọc được meta); mở/xác nhận theo lô, khoá bằng ackSecret.
	mux.Handle("POST /api/inbox/open-batch", httpx.Handler(a.InboxOpenBatch))
	mux.Handle("POST /api/inbox/ack-batch", httpx.Handler(a.InboxAckBatch))
	mux.Handle("POST /api/inbox/{tag}/ack", httpx.Handler(a.InboxAck))
	// Yêu cầu xác minh: tạo hộp trả lời cần đăng nhập; nộp một lần và đọc-xong-xoá thì không.
	mux.Handle("POST "+vpRequestsPath, noStore(authed(a.CreateVPRequest)))
	mux.Handle("POST "+vpRequestsPath+"/{id}/answer", noStore(httpx.Handler(a.AnswerVPRequest)))
	mux.Handle("POST "+vpRequestsPath+"/{id}/read", noStore(httpx.Handler(a.ReadVPRequest)))

	// --- Cần đăng nhập ---
	mux.Handle("GET /api/auth/me", authed(a.AuthMe))
	mux.Handle("POST /api/ipfs/pin", authed(a.PinIPFS))
	mux.Handle("POST /api/did/save", authed(a.SaveDID))
	mux.Handle("POST /api/did/update", authed(a.UpdateDID))
	mux.Handle("POST /api/did/self-status", authed(a.SelfDIDStatus))

	// --- Issuer ---
	mux.Handle("GET /api/issuer/stats", role(a.IssuerStats, "issuer"))
	mux.Handle("GET /api/issuer/credentials", role(a.IssuerCredentials, "issuer"))
	mux.Handle("GET /api/issuer/batches", role(a.IssuerBatches, "issuer"))
	mux.Handle("GET /api/issuer/credentials/{vcId}", role(a.IssuerCredential, "issuer"))
	mux.Handle("GET /api/issuer/credentials/{vcId}/envelope", role(a.IssuerEnvelope, "issuer"))
	// N chỉ số trạng thái ngẫu nhiên chưa dùng cho lô cấp mới (gợi ý; chỉ requireAuth + vai trò issuer).
	mux.Handle("GET /api/issuer/status-list/free", role(a.IssuerStatusFree, "issuer"))
	// Bản dải bit trạng thái do đơn vị cấp ký; quyền trên chuỗi kiểm trong handler, sau các phép kiểm rẻ.
	mux.Handle("GET /api/issuer/status-list/signed", role(a.SignedStatusState, "issuer"))
	mux.Handle("POST /api/issuer/status-list/signed", role(a.PublishSignedStatus, "issuer"))
	mux.Handle("POST /api/issuer/credentials", onchain(a.IssueCredential, "issuer", "issuer"))
	// H-1: kiểm khô — cùng middleware như tuyến thật, chạy các phép kiểm trước bước xác minh giao dịch.
	mux.Handle("POST /api/issuer/credentials/check", onchain(a.CheckIssueCredential, "issuer", "issuer"))
	mux.Handle("POST /api/issuer/credentials/{vcId}/reissue/check",
		onchain(a.CheckReissueCredential, "issuer", "issuer"))
	mux.Handle("POST /api/issuer/credentials/{vcId}/revoke", role(a.ChangeVCStatus("revoked"), "issuer"))
	mux.Handle("POST /api/issuer/credentials/{vcId}/suspend", role(a.ChangeVCStatus("suspended"), "issuer"))
	// C3: cấp lại; P4.2: ví mới của holder; C2: issuer cha xem xét VC của sub-issuer.
	mux.Handle("POST /api/issuer/credentials/{vcId}/reissue", onchain(a.ReissueCredential, "issuer", "issuer"))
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
	mux.Handle("POST /api/holder/presentations", authed(a.CreatePresentation))
	mux.Handle("GET /api/holder/shares", authed(a.HolderShares))
	mux.Handle("DELETE /api/holder/shares/{token}", authed(a.RevokeShare))

	// --- Xác minh (mọi tài khoản đã đăng nhập; lịch sử chỉ của chính mình) ---
	mux.Handle("POST /api/verify/share/{token}/record", noStore(authed(a.VerifyAndRecord)))
	mux.Handle("GET /api/verify/history", authed(a.VerifyHistory))

	// --- Admin ---
	// V1: MỌI tuyến admin đối chiếu quyền trên chuỗi (không riêng tuyến ghi) —
	// admin bị thu hồi ngoài ứng dụng không được đọc tiếp nhật ký và văn bằng.
	// Offline thì IsActiveAdmin đọc CSDL nên hành vi không đổi. Khớp TypeScript.
	mux.Handle("GET /api/admin/overview", onchain(a.AdminOverview, "admin", "admin", "root"))
	mux.Handle("GET /api/admin/analytics", onchain(a.AdminAnalytics, "admin", "admin", "root"))
	mux.Handle("GET /api/admin/issuers", onchain(a.AdminIssuers(), "admin", "admin", "root"))
	// Vòng 140: danh sách quản trị viên chỉ root xem (admin không thao tác được lên admin khác).
	mux.Handle("GET /api/admin/admins", onchain(a.AdminAdmins(), "admin", "root"))
	// Danh sách đọc từ chuỗi, lọc theo trạng thái; kind=admins chỉ root (kiểm trong handler).
	mux.Handle("GET /api/admin/roster/{kind}", onchain(a.AdminRoster, "admin", "admin", "root"))
	mux.Handle("GET /api/admin/check/{address}", onchain(a.AdminCheckAddress, "admin", "admin", "root"))
	mux.Handle("GET /api/admin/credentials/{vcId}", onchain(a.AdminCredential, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/credentials/{vcId}/revoke",
		onchain(a.ChangeVCStatus("revoked"), "admin", "admin", "root"))
	mux.Handle("POST /api/admin/credentials/{vcId}/suspend",
		onchain(a.ChangeVCStatus("suspended"), "admin", "admin", "root"))
	mux.Handle("POST /api/admin/dids/{address}/status",
		onchain(a.AdminDIDStatus, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/credentials/{vcId}/reinstate",
		onchain(a.ChangeVCStatus("active"), "admin", "admin", "root"))
	mux.Handle("GET /api/admin/audit", onchain(a.AdminAudit, "admin", "admin", "root"))
	// GĐ5 (E2, E3): đối soát chỉ mục ↔ chuỗi và kiểm chuỗi băm nhật ký — chỉ đọc.
	mux.Handle("GET /api/admin/audit/verify", onchain(a.AdminAuditVerify, "admin", "admin", "root"))
	mux.Handle("GET /api/admin/reconcile", onchain(a.AdminReconcile, "admin", "admin", "root"))
	// C2/C3/P4.2 (nâng cấp 13/11): xem xét theo lô, nối liên kết cấp lại, chuyển ví.
	mux.Handle("GET /api/admin/issuers/{address}/credentials",
		onchain(a.AdminIssuerCredentials, "admin", "admin", "root"))
	mux.Handle("GET /api/admin/issuers/{address}/batches",
		onchain(a.AdminIssuerBatches, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/credentials/batch", onchain(a.AdminBatch, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/batches/{root}/revoke", onchain(a.AdminRevokeRoot, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/identity-migrations", onchain(a.AdminRecordMigration, "admin", "admin", "root"))
	mux.Handle("GET /api/admin/identity-migrations/{address}", onchain(a.AdminMigration, "admin", "admin", "root"))

	// --- Quản trị quyền hạn trên chuỗi ---
	// Đường dẫn phải khớp từng ký tự với backend TypeScript
	// (backend/src/routes/admin.routes.ts), nếu không bộ chọn backend ở thanh
	// trên sẽ đổi được máy chủ mà màn hình lại gãy.
	mux.Handle("GET /api/admin/authority/root", onchain(a.AuthorityRoot, "admin", "admin", "root"))
	mux.Handle("GET /api/admin/authority/role/{address}", onchain(a.AuthorityRole, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/authority/admins", onchain(a.AuthorityGrantAdmin, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/authority/admins/{address}/revoke",
		onchain(a.AuthorityRevokeAdmin, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/authority/issuers",
		onchain(a.AuthorityApproveIssuer, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/authority/issuers/{address}/status",
		onchain(a.AuthorityIssuerStatus, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/authority/issuers/{address}/renew",
		onchain(a.AuthorityIssuerRenew, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/authority/root/propose", onchain(a.AuthorityProposeRoot, "admin", "admin", "root"))
	mux.Handle("POST /api/admin/authority/root/cancel",
		onchain(a.AuthorityCancelRootTransfer, "admin", "admin", "root"))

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
