/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** URL đầy đủ của backend Go khi triển khai, vd. https://x.onrender.com/api. */
  readonly VITE_API_GO_URL?: string;
  /** Thông số chuỗi — sinh ra từ `chain.env` bởi `scripts/sync-chain-env.sh`. */
  readonly VITE_CONTRACT_ADDRESS?: string;
  readonly VITE_CHAIN_FULLNODE?: string;
  readonly VITE_CHAIN_ID?: string;
  /** Khoá API fullnode tuỳ chọn (công khai, giới hạn theo origin), gửi ở Authorization: Bearer. */
  readonly VITE_CHAIN_API_KEY?: string;
  /** Nút phụ để đối chiếu khi xác minh (nhà cung cấp khác), cách nhau bằng dấu phẩy; trống = tắt. */
  readonly VITE_CHAIN_FULLNODES?: string;
  /** Trang faucet web của Aptos testnet (liên kết hướng dẫn khi dịch vụ không bật vòi phí giao dịch). */
  readonly VITE_CHAIN_FAUCET_PAGE?: string;
  readonly VITE_CHAIN_EXPLORER?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
