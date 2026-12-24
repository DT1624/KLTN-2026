import { IconChevronLeft, IconChevronRight } from "./icons";
import { useT } from "../hooks/useLang";

/**
 * Nút trước/sau cho danh sách phân trang theo limit/offset (theo mẫu AuditTab).
 * Máy chủ trả mảng, không trả tổng số: "còn trang sau" = số mục của trang == limit.
 * Truyền `pages` khi biết tổng số trang (danh sách cục bộ) để hiện "trang x/y".
 */
export default function Pager({ page, onPage, hasNext, pages }: {
  /** Số trang bắt đầu từ 0. */
  page: number;
  onPage: (p: number) => void;
  hasNext: boolean;
  pages?: number;
}) {
  const { t } = useT();
  if (page === 0 && !hasNext) return null;
  return (
    <div className="mt-4 flex flex-wrap items-center justify-end gap-2">
      <button className="btn-secondary inline-flex items-center gap-1" type="button"
        disabled={page === 0} onClick={() => onPage(Math.max(0, page - 1))}>
        <IconChevronLeft />
        {t("Trang trước", "Previous")}
      </button>
      <span className="text-sm text-muted tabular-nums">
        {t("Trang", "Page")} {pages ? `${page + 1}/${pages}` : page + 1}
      </span>
      <button className="btn-secondary inline-flex items-center gap-1" type="button"
        disabled={!hasNext} onClick={() => onPage(page + 1)}>
        {t("Trang sau", "Next")}
        <IconChevronRight />
      </button>
    </div>
  );
}
