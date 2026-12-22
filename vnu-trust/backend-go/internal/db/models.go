package db

import "time"

type Entity struct {
	ID           string    `json:"id"`
	Address      string    `json:"address"`
	PublicKeyHex string    `json:"public_key_hex"`
	DID          string    `json:"did"`
	Role         string    `json:"role"`
	Label        string    `json:"label"`
	Email        *string   `json:"email"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type DIDDocument struct {
	ID           string         `json:"id"`
	EntityID     string         `json:"entity_id"`
	DID          string         `json:"did"`
	DocumentCID  string         `json:"document_cid"`
	DocumentHash string         `json:"document_hash"`
	DocJSON      map[string]any `json:"doc_json"`
	Version      int            `json:"version"`
	Status       string         `json:"status"`
	TxHash       string         `json:"tx_hash"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

type Credential struct {
	ID            string     `json:"id"`
	VCID          string     `json:"vc_id"`
	IssuerDID     string     `json:"issuer_did"`
	IssuerAddress string     `json:"issuer_address"`
	VCType        int        `json:"vc_type"`
	ContentHash   string     `json:"content_hash"`
	ProofValue    string     `json:"proof_value"`
	Status        string     `json:"status"`
	StatusReason  *string    `json:"status_reason"`
	IssuedAt      time.Time  `json:"issued_at"`
	ExpiresAt     *time.Time `json:"expires_at"`
	TxHash        string     `json:"tx_hash"`
	StatusTxHash  *string    `json:"status_tx_hash"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	// C3: vc_id của văn bằng mà văn bằng này thay thế / văn bằng thay cho nó.
	ReplacesVCID   *string `json:"replaces_vc_id"`
	ReplacedByVCID *string `json:"replaced_by_vc_id"`
	// Gói v3: chỉ số trong danh sách trạng thái của issuer (nằm trong dải của lô), gốc + bằng chứng
	// Merkle của lô, giao dịch neo. Cột luôn có giá trị trong CSDL; giữ kiểu con trỏ để JSON/mã cũ không đổi.
	StatusIndex  *int     `json:"status_index"`
	MerkleRoot   *string  `json:"merkle_root"`
	MerkleProof  []string `json:"merkle_proof"`
	AnchorTxHash *string  `json:"anchor_tx_hash"`
}

// VCBatch là một lô đã neo (bảng vc_batches): gốc Merkle phủ dải chỉ số [Start, Start+Count) của đơn
// vị cấp. Lô đăng ký trước, từng văn bằng (Credential) tải sau nên số văn bằng đã nhận có thể < Count.
type VCBatch struct {
	MerkleRoot    string    `json:"merkle_root"`
	IssuerAddress string    `json:"issuer_address"`
	IssuerDID     string    `json:"issuer_did"`
	VCType        int       `json:"vc_type"`
	Start         int       `json:"start_index"`
	Count         int       `json:"item_count"`
	AnchorTxHash  string    `json:"anchor_tx_hash"`
	AnchoredAt    time.Time `json:"anchored_at"`
	CreatedAt     time.Time `json:"created_at"`
}

type Presentation struct {
	ID          string    `json:"id"`
	VPID        string    `json:"vp_id"`
	HolderDID   string    `json:"holder_did"`
	VerifierDID *string   `json:"verifier_did"`
	IPFSCid     *string   `json:"ipfs_cid"`
	VPHash      string    `json:"vp_hash"`
	ProofValue  string    `json:"proof_value"`
	Challenge   *string   `json:"challenge"`
	CreatedAt   time.Time `json:"created_at"`
}

type ShareToken struct {
	Token     string     `json:"token"`
	VPID      string     `json:"vp_id"`
	HolderDID string     `json:"holder_did"`
	IPFSCid   *string    `json:"ipfs_cid"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at"`
	ViewCount int        `json:"view_count"`
	CreatedAt time.Time  `json:"created_at"`
}
