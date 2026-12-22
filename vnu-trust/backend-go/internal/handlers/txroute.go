package handlers

import (
	"context"

	"github.com/vnu-trust/backend-go/internal/chain"
	"github.com/vnu-trust/backend-go/internal/db"
)

// Chọn đường xác minh theo LOẠI giao dịch, không theo vai trò người gọi: payload.type == "multisig_payload" là giao
// dịch THỰC THI của hội đồng (VerifyMultisigTx: người gửi ∈ owners kiểm trong chain); còn lại là giao dịch thường
// (VerifyTxArgs). Giao dịch được đọc MỘT lần rồi dùng cho cả hai việc (chọn đường và xác minh), không đọc lại.

// readRoutedTx đọc giao dịch và cho biết nó có phải thực thi multisig không. Chưa thấy giao dịch → (nil, false,
// nil): bước xác minh sau đó báo "Không tìm thấy giao dịch này trên chuỗi". Offline không có giao dịch để đọc.
func (a *API) readRoutedTx(ctx context.Context, txHash string) (*chain.Transaction, bool, error) {
	if a.Chain.Offline() {
		return nil, false, nil
	}
	tx, err := a.Chain.GetTransaction(ctx, txHash)
	if err != nil {
		return nil, false, err
	}
	return tx, tx != nil && tx.Payload.Type == "multisig_payload", nil
}

// verifyRoutedTx xác minh giao dịch đã đọc (readRoutedTx) theo đường đã chọn và trả nó để đọc sự kiện. Offline:
// VerifyTransactionArgs trả nil, nil (không có giao dịch nào được đọc).
func (a *API) verifyRoutedTx(ctx context.Context, actor *db.Entity, tx *chain.Transaction, multisig bool, txHash, fn string, args []chain.Arg) (*chain.Transaction, error) {
	if a.Chain.Offline() {
		return a.Chain.VerifyTransactionArgs(ctx, txHash, fn, actor.Address, args)
	}
	if multisig {
		return a.Chain.VerifyMultisigTx(ctx, tx, fn, actor.Address, args)
	}
	return a.Chain.VerifyTxArgs(tx, fn, actor.Address, args)
}
