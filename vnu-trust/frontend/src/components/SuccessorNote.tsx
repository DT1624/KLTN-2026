import { Mono } from "./ui";

/**
 * Đơn vị kế nhiệm ghi trên chuỗi (trust_window::link_successor). Chỉ là thông tin: không đổi kết luận xác minh.
 * Không tự đọc chuỗi, nơi gọi đưa dữ liệu đã đọc; không có kế nhiệm (hoặc gói chưa có module) thì không hiện gì.
 */
export default function SuccessorNote({ address, name }: { address: string | null | undefined; name?: string }) {
  if (!address) return null;
  return (
    <p className="mt-1 text-sm">
      Đơn vị này đã được thay bằng {name && <><strong>{name}</strong>{" · "}</>}<Mono value={`did:vnu:${address}`} />{" "}
      <span className="text-muted">(thông tin, không đổi kết luận xác minh)</span>
    </p>
  );
}
