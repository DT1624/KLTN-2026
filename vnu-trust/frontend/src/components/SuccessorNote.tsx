import { Mono } from "./ui";
import { useT } from "../hooks/useLang";

/**
 * Đơn vị kế nhiệm ghi trên chuỗi (trust_window::link_successor). Chỉ là thông tin: không đổi kết luận xác minh.
 * Không tự đọc chuỗi, nơi gọi đưa dữ liệu đã đọc; không có kế nhiệm (hoặc gói chưa có module) thì không hiện gì.
 */
export default function SuccessorNote({ address, name }: { address: string | null | undefined; name?: string }) {
  const { t } = useT();
  if (!address) return null;
  return (
    <p className="mt-1 text-sm">
      {t("Đơn vị này đã được thay bằng", "This issuer has been succeeded by")} {name && <><strong>{name}</strong>{" · "}</>}<Mono value={`did:vnu:${address}`} />{" "}
      <span className="text-muted">{t("(thông tin, không đổi kết luận xác minh)", "(for information, does not change the result)")}</span>
    </p>
  );
}
