/**
 * Cấu hình dịch vụ phía sau: chỉ dùng backend Go (net/http + pgx).
 *
 * Chạy máy nhà: proxy của Vite chuyển /api-go sang cổng 4001.
 * Triển khai lên host: đặt URL đầy đủ lúc build, ví dụ
 * VITE_API_GO_URL=https://vnu-trust-go.onrender.com/api — giao diện gọi thẳng
 * sang đó (CORS do FRONTEND_ORIGIN của backend cho phép).
 */
export type BackendId = "go";

export interface BackendInfo {
  id: BackendId;
  label: string;
  base: string;
  port: number;
  tech: string;
}

const goBase = (import.meta.env?.VITE_API_GO_URL || "/api-go").replace(/\/$/, "");

const GO: BackendInfo = { id: "go", label: "Go", base: goBase, port: 4001, tech: "net/http + pgx" };

export function getBackend(): BackendInfo {
  return GO;
}
