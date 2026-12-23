import type { ReactNode } from "react";
import { Link } from "react-router-dom";

/**
 * Lời dẫn sang trang Hội đồng cho việc chỉ hội đồng gốc làm được (thu hồi văn bằng/lô/DID, cấp bit uỷ quyền,
 * đóng cửa sổ bất tín nhiệm…). Quản trị viên không ký trực tiếp các việc này: root gói v3 là tài khoản đa chữ ký
 * nên giao dịch phải đi qua đề xuất, phiếu và thực thi ở /council.
 */
export default function CouncilNote({ children }: { children: ReactNode }) {
  return (
    <p className="text-sm text-muted max-w-prose">
      {children} Việc này chỉ Hội đồng gốc làm được: <Link className="link" to="/council">trình Hội đồng</Link>.
    </p>
  );
}
