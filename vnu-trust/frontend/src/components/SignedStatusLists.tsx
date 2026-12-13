import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useChainMode } from "../hooks/useChain";
import { chainViews } from "../lib/verify";
import { statusBase } from "../lib/vcBuild";
import { signStatusList, signedListLabel, type SignedListState } from "../lib/statusListDoc";
import { Alert, Badge, Row, Section } from "./ui";

const PURPOSES = [
  { id: "revocation", label: "Thu hồi", code: 0 },
  { id: "suspension", label: "Tạm ngưng", code: 1 },
] as const;

/**
 * Bản ký danh sách trạng thái của đơn vị cấp. Khoá truy vấn nằm dưới "issuer" nên mọi thao tác thu hồi, tạm ngưng,
 * cấp lại đều làm mới khối này và nó tự nhắc ký lại; không chặn các thao tác đó.
 */
export default function SignedStatusLists() {
  const qc = useQueryClient();
  const { wallet } = useWallet();
  const { live } = useChainMode();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const q = useQuery({
    queryKey: ["issuer", "status-list-signed"],
    queryFn: () => api.get<{ items: SignedListState[] }>("/issuer/status-list/signed"),
    enabled: live, retry: false,
  });
  // Không nối chuỗi thì không có dải bit thật để ký.
  if (!live || (!q.data && !q.isError)) return null;

  const rows = (q.data?.items ?? []).map((s) => ({ s, l: signedListLabel(s) }));
  const resign = rows.some((r) => r.l.resign);

  const sign = async () => {
    if (!wallet) return;
    setBusy(true); setError("");
    try {
      const views = chainViews(); // bộ đọc mới: không dùng lại dải bit đã nhớ
      for (const p of PURPOSES) {
        const bits = await views.getStatusList(wallet.address, p.code);
        if (!bits) throw new Error("Không đọc được danh sách trạng thái trên chuỗi, hãy thử lại.");
        const document = await signStatusList({
          wallet, purpose: p.id, bits, url: `${statusBase()}/status/${wallet.address}/${p.id}`,
        });
        await api.post("/issuer/status-list/signed", { document });
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      await qc.invalidateQueries({ queryKey: ["issuer", "status-list-signed"] });
      setBusy(false);
    }
  };

  return (
    <Section title="Danh sách trạng thái có chữ ký"
      description="Giúp bên ngoài kiểm trạng thái văn bằng theo chuẩn W3C bằng chữ ký của bạn, không cần đọc chuỗi. Sau mỗi lần thu hồi hoặc tạm ngưng nên ký lại."
      actions={(
        <button type="button" className={resign ? "btn-primary" : "btn-secondary"} disabled={busy || !wallet} onClick={() => void sign()}>
          {busy ? "Đang ký…" : rows.some((r) => r.s.state !== "none") ? "Ký lại cả hai danh sách" : "Ký cả hai danh sách"}
        </button>
      )}>
      <div className="space-y-4">
        {q.isError && <Alert tone="warn">Không đọc được trạng thái bản ký: {(q.error as Error).message}</Alert>}
        <dl className="space-y-1">
          {rows.map(({ s, l }) => (
            <Row key={s.purpose} label={PURPOSES.find((p) => p.id === s.purpose)?.label ?? s.purpose}>
              <span className="inline-flex flex-wrap items-center gap-2">
                <Badge tone={l.tone}>{l.text}</Badge>
                {s.validUntil && <span className="text-sm text-muted">hạn {new Date(s.validUntil).toLocaleString("vi-VN")}</span>}
              </span>
            </Row>
          ))}
        </dl>
        <p className="text-sm text-muted">Bản ký không phản ánh việc tạm ngưng cả lô và cửa sổ bất tín nhiệm: hai thứ đó chỉ có trên chuỗi.</p>
        {resign && (
          <Alert tone="warn" title="Cần ký lại danh sách trạng thái">
            Bản ký không còn khớp chuỗi hoặc sắp hết hạn. Bản không còn khớp thì dịch vụ ngừng dùng và trả bản mới nhất không có
            chữ ký. Các thao tác thu hồi, tạm ngưng đã ký vẫn có hiệu lực.
          </Alert>
        )}
        {error && <Alert tone="bad" title="Chưa ký được">{error}</Alert>}
      </div>
    </Section>
  );
}
