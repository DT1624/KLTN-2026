import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import QRCode from "qrcode";
import type { EffectiveStatus } from "../lib/api";
import { useTitle } from "../hooks/useTitle";
import CredentialFields from "../components/CredentialFields";
import { Alert } from "../components/ui";

/** Một văn bằng đưa ra bản in: đúng phần người học đã chọn tiết lộ (cùng phần nằm trong liên kết chia sẻ). */
export interface PrintItem {
  title: string;
  plain: Record<string, unknown>;
  status: EffectiveStatus;
}

export interface PrintJob {
  link: string;
  expiresAt: string;
  items: PrintItem[];
}

// Chỉ giữ trong bộ nhớ trang: nội dung văn bằng không được ghi vào history/sessionStorage.
// Tải lại trang thì mất, người học quay về két và tạo lại.
let job: PrintJob | null = null;
export function setPrintJob(j: PrintJob | null): void { job = j; }

/** Liên kết rút gọn để đọc trên giấy: giữ gốc + 8 ký tự đầu token; khoá giải mã chỉ nằm trong mã QR. */
export function shortLink(link: string): string {
  const i = link.indexOf("#");
  const base = i < 0 ? link : link.slice(0, i);
  const m = /^(.*\/verify\/)([^/]+)$/.exec(base);
  return m ? `${m[1]}${(m[2] ?? "").slice(0, 8)}…` : base;
}

const STATUS_WARN: Partial<Record<EffectiveStatus, string>> = {
  revoked: "đã bị thu hồi",
  suspended: "đang bị tạm ngưng",
  expired: "đã hết hạn",
  unknown: "chưa kiểm được trạng thái trên chuỗi",
};

// Khổ A4; chỉ phần .print-sheet hiện ra khi in nên không phụ thuộc cấu trúc menu/thanh bên của Layout.
const PRINT_CSS = `
@page { size: A4; margin: 15mm; }
@media print {
  body * { visibility: hidden !important; }
  .print-sheet, .print-sheet * { visibility: visible !important; }
  .print-sheet { position: absolute; left: 0; top: 0; width: 100%; box-shadow: none !important; border: 0 !important; }
  .no-print { display: none !important; }
  .print-item { break-inside: avoid; }
}`;

export default function PrintCredential() {
  useTitle("In văn bằng");
  const [qrUrl, setQrUrl] = useState("");
  const j = job;

  useEffect(() => {
    if (!j) return;
    // QR sinh từ đúng liên kết chia sẻ (có #k=), cùng chuỗi với mã QR hiện trong két.
    let live = true;
    QRCode.toDataURL(j.link, { width: 480, margin: 2 }).then((u) => { if (live) setQrUrl(u); }, () => { /* không có QR: vẫn in được phần chữ */ });
    return () => { live = false; };
  }, [j]);

  if (!j) {
    return (
      <div className="space-y-4">
        <Alert tone="warn">Không có bản in nào đang chờ. Hãy chọn văn bằng, tạo liên kết chia sẻ rồi nhấn "In văn bằng".</Alert>
        <Link className="btn-secondary" to="/holder">Về két văn bằng</Link>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <style>{PRINT_CSS}</style>
      <div className="no-print flex flex-wrap gap-2">
        <button type="button" className="btn-primary" onClick={() => window.print()}>In</button>
        <Link className="btn-secondary" to="/holder">Quay lại két</Link>
      </div>

      <article className="print-sheet sheet p-6 space-y-6" aria-label="Bản in văn bằng">
        <h1 className="text-xl font-semibold">Văn bằng, chứng chỉ số (bản in)</h1>
        {j.items.map((it, k) => {
          const warn = STATUS_WARN[it.status];
          return (
            <section key={k} className="print-item space-y-3 border-t border-rule pt-4">
              <h2 className="text-lg font-semibold">{it.title}</h2>
              {warn && <Alert tone="warn">Văn bằng này {warn}: bản in chỉ để tham khảo, không có giá trị nếu kết quả xác minh không đạt.</Alert>}
              <CredentialFields vc={it.plain} />
            </section>
          );
        })}

        <section className="print-item border-t border-rule pt-4 flex flex-wrap items-start gap-6">
          {qrUrl && <img src={qrUrl} alt="Mã QR của liên kết chia sẻ văn bằng" width={200} height={200} />}
          <div className="space-y-2 max-w-prose">
            <p className="font-semibold">Quét để xác minh: mở trong trình duyệt, xác minh trên chuỗi.</p>
            <p className="hex break-all" aria-label="Liên kết rút gọn">{shortLink(j.link)}</p>
            <p className="text-sm">
              Liên kết có hiệu lực đến <strong>{new Date(j.expiresAt).toLocaleString("vi-VN")}</strong>; sau đó (hoặc khi người học thu hồi) không mở được nữa.
            </p>
            <p className="text-sm text-muted">Mã QR chứa cả khoá giải mã: ai có bản in còn trong hạn đều xem và xác minh được phần đã chọn tiết lộ.</p>
          </div>
        </section>
      </article>
    </div>
  );
}
