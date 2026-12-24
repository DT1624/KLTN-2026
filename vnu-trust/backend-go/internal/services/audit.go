package services

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/vnu-trust/backend-go/internal/auth"
)

// Nhật ký kiểm toán cho các thao tác làm thay đổi trạng thái tin cậy.
//
// Bảng audit_log có sẵn trong lược đồ nhưng trước đây KHÔNG backend nào ghi
// vào — tuyến GET /admin/audit luôn trả rỗng. Một hệ thống văn bằng mà không
// ghi lại được "ai thu hồi cái gì, lúc nào" thì mất đúng thứ nó hứa hẹn.
//
// Tên hành động phải giống hệt backend TypeScript
// (backend/src/services/audit.service.ts), nếu không lịch sử sẽ vỡ thành hai
// loại tuỳ theo backend nào xử lý yêu cầu.
const (
	AuditDIDSave   = "did.save"
	AuditDIDUpdate = "did.update"
	// Admin kiểm duyệt DID — cùng tên với backend TypeScript.
	AuditDIDSuspend    = "did.suspend"
	AuditDIDReactivate = "did.reactivate"
	AuditDIDRevoke     = "did.revoke"
	AuditVCIssue       = "vc.issue"
	AuditVCRevoke      = "vc.revoke"
	AuditVCSuspend     = "vc.suspend"
	AuditVCReinstate   = "vc.reinstate"
	// Admin thu hồi cả lô (vc_anchor::admin_revoke_root)
	AuditVCRevokeRoot = "vc.revoke_root"
	// Nâng cấp 13/11: cấp lại (C3) và chuyển danh tính khi mất khoá (P4.2)
	AuditVCReissue   = "vc.reissue"
	AuditVCLink      = "vc.link"
	AuditDIDMigrate  = "did.migrate"
	AuditShareCreate = "share.create"
	AuditShareRevoke = "share.revoke"
	// Vòi phí giao dịch: dịch vụ cấp APT cho chính ví đăng nhập (target = mã giao dịch).
	AuditGasDrip = "gas.drip"

	// GĐ4 (D4): tra liên kết chuyển ví của một địa chỉ (máy chủ không còn chặn theo "đã cấp cho ví đó").
	AuditHolderMigrationLookup = "holder.migration.lookup"

	// Quản trị quyền hạn trên chuỗi
	AuditGrantAdmin         = "authority.grant_admin"
	AuditRevokeAdmin        = "authority.revoke_admin"
	AuditAdminSuspended     = "authority.admin_suspended"
	AuditAdminActive        = "authority.admin_active"
	AuditApproveIssuer      = "authority.approve_issuer"
	AuditIssuerSuspended    = "authority.issuer_suspended"
	AuditIssuerActive       = "authority.issuer_active"
	AuditIssuerRevoked      = "authority.issuer_revoked"
	AuditIssuerRenewed      = "issuer.renew"
	AuditProposeRoot        = "authority.propose_root"
	AuditAcceptRoot         = "authority.accept_root"
	AuditCancelRootTransfer = "authority.cancel_root_transfer"
)

// Audit ghi một dòng nhật ký. Lỗi ghi KHÔNG được làm hỏng thao tác chính:
// người dùng đã thu hồi xong văn bằng rồi, không thể báo họ là thất bại chỉ
// vì phần ghi chép phụ trợ gặp sự cố — chỉ log lại rồi đi tiếp.
func (s *Store) Audit(ctx context.Context, actor, action string, target *string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		slog.Error("không dựng được detail nhật ký kiểm toán", "err", err, "action", action)
		return
	}
	if target != nil && *target == "" {
		target = nil
	}
	// Băm đúng thứ sẽ nằm trong JSONB: đi vòng marshal → unmarshal, như tuyến verify đọc lại.
	var detailAny any
	if err := json.Unmarshal(raw, &detailAny); err != nil {
		slog.Error("không dựng được detail nhật ký kiểm toán", "err", err, "action", action)
		return
	}
	if err := s.auditChained(ctx, actor, action, target, raw, detailAny); err != nil {
		slog.Error("không ghi được nhật ký kiểm toán", "err", err, "actor", actor, "action", action)
	}
}

// auditZeroHash là prev_hash của hàng đầu tiên trong chuỗi băm.
const auditZeroHash = "0x0000000000000000000000000000000000000000000000000000000000000000"

// auditTimeLayout: mili giây, UTC — giống Date#toISOString() bên TypeScript.
const auditTimeLayout = "2006-01-02T15:04:05.000Z"

// auditRowHash = sha3_256(canonical({prev, actor, action, target, detail, at})), theo bất biến #5.
func auditRowHash(prev, actor, action string, target *string, detail any, at time.Time) string {
	var t any
	if target != nil {
		t = *target
	}
	return auth.SHA3256Hex(map[string]any{
		"prev":   prev,
		"actor":  actor,
		"action": action,
		"target": t,
		"detail": detail,
		"at":     at.UTC().Format(auditTimeLayout),
	})
}

// auditChained ghi một hàng trong MỘT giao dịch có khoá cố vấn, nối vào chuỗi băm.
func (s *Store) auditChained(ctx context.Context, actor, action string, target *string, raw []byte, detail any) error {
	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727274)`); err != nil {
		return err
	}
	prev := auditZeroHash
	err = tx.QueryRow(ctx,
		`SELECT row_hash FROM audit_log WHERE row_hash IS NOT NULL ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		prev = auditZeroHash
	}
	at := time.Now().UTC().Truncate(time.Millisecond)
	rowHash := auditRowHash(prev, actor, action, target, detail, at)
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_log (actor, action, target, detail, created_at, prev_hash, row_hash)
		 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		actor, action, target, raw, at, prev, rowHash); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AuditVerifyResult là kết quả duyệt chuỗi băm nhật ký.
type AuditVerifyResult struct {
	OK       bool   `json:"ok"`
	Checked  int    `json:"checked"`
	Legacy   int    `json:"legacy"`
	BrokenAt *int64 `json:"brokenAt"`
}

// AuditVerify duyệt các hàng có row_hash theo id tăng; hàng cũ chưa có băm chỉ được đếm vào legacy.
func (s *Store) AuditVerify(ctx context.Context) (*AuditVerifyResult, error) {
	res := &AuditVerifyResult{OK: true}
	if err := s.DB.Pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_log WHERE row_hash IS NULL`).Scan(&res.Legacy); err != nil {
		return nil, err
	}
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT id, actor, action, target, detail, created_at, prev_hash, row_hash
		   FROM audit_log WHERE row_hash IS NOT NULL ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	expected := auditZeroHash
	for rows.Next() {
		var id int64
		var actor, action string
		var target, prevHash, rowHash *string
		var detailRaw []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &actor, &action, &target, &detailRaw, &createdAt, &prevHash, &rowHash); err != nil {
			return nil, err
		}
		res.Checked++
		var detail any
		ok := prevHash != nil && rowHash != nil && *prevHash == expected &&
			json.Unmarshal(detailRaw, &detail) == nil &&
			auditRowHash(*prevHash, actor, action, target, detail, createdAt) == *rowHash
		if !ok {
			res.OK = false
			res.BrokenAt = &id
			return res, nil
		}
		expected = *rowHash
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

// AuditEntry là một dòng nhật ký trả về cho tuyến quản trị. Tên trường giữ
// nguyên dạng snake_case của bảng để khớp `SELECT *` bên backend TypeScript.
type AuditEntry struct {
	ID        int64           `json:"id"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Target    *string         `json:"target"`
	Detail    json.RawMessage `json:"detail"`
	CreatedAt time.Time       `json:"created_at"`
}

func (s *Store) AuditList(ctx context.Context, limit, offset int) ([]AuditEntry, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT id, actor, action, target, detail, created_at
		   FROM audit_log ORDER BY created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var detail []byte
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Detail = json.RawMessage(detail)
		out = append(out, e)
	}
	return out, rows.Err()
}
