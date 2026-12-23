import type { ReactNode } from "react";
import { useId, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, session, type AuditVerifyResponse, type ReconcileResponse } from "../../lib/api";
import { AUDIT_GROUPS, auditMeta, type AuditGroup } from "../../lib/constants";
import { Section, Badge, Mono, Spinner, Empty, Alert } from "../../components/ui";
import Pager from "../../components/Pager";
import { PAGE_SIZE } from "../../lib/pageSize";
import { SplitPane } from "../../components/Tabs";

interface AuditRow {
  id: number;
  actor: string;
  action: string;
  target: string | null;
  detail: Record<string, unknown> | null;
  created_at: string;
}

const PAGE = PAGE_SIZE;

/** Kiểm chuỗi băm nhật ký và đối soát chỉ mục CSDL với chuỗi (Phụ lục E2, E3). */
function IntegrityChecks() {
  const [verify, setVerify] = useState<{ busy: boolean; res?: AuditVerifyResponse; err?: string }>({ busy: false });
  const [recon, setRecon] = useState<{ busy: boolean; res?: ReconcileResponse; err?: string }>({ busy: false });

  const runVerify = async () => {
    setVerify({ busy: true });
    try {
      setVerify({ busy: false, res: await api.get<AuditVerifyResponse>("/admin/audit/verify") });
    } catch (e) {
      setVerify({ busy: false, err: (e as Error).message });
    }
  };
  const [driftPage, setDriftPage] = useState(0);
  const [unreadPage, setUnreadPage] = useState(0);
  const runRecon = async () => {
    setRecon({ busy: true });
    setDriftPage(0);
    setUnreadPage(0);
    try {
      setRecon({ busy: false, res: await api.get<ReconcileResponse>("/admin/reconcile") });
    } catch (e) {
      setRecon({ busy: false, err: (e as Error).message });
    }
  };

  const driftPages = Math.max(1, Math.ceil((recon.res?.drift.length ?? 0) / PAGE_SIZE));
  const curDriftPage = Math.min(driftPage, driftPages - 1);
  const unreadPages = Math.max(1, Math.ceil((recon.res?.unreadable.length ?? 0) / PAGE_SIZE));
  const curUnreadPage = Math.min(unreadPage, unreadPages - 1);

  return (
    <Section title="Kiểm tra toàn vẹn">
      <div className="flex flex-wrap gap-2">
        <button type="button" className="btn-secondary" disabled={verify.busy} onClick={() => void runVerify()}>
          {verify.busy ? "Đang kiểm…" : "Kiểm chuỗi băm nhật ký"}
        </button>
        <button type="button" className="btn-secondary" disabled={recon.busy} onClick={() => void runRecon()}>
          {recon.busy ? "Đang đối soát…" : "Đối soát với chuỗi"}
        </button>
      </div>

      <div className="mt-4 space-y-3" aria-live="polite">
        {verify.err && <Alert tone="bad" title="Không kiểm được nhật ký">{verify.err}</Alert>}
        {verify.res && (verify.res.ok ? (
          <Alert tone="ok" title="Nguyên vẹn">
            Đã kiểm {verify.res.checked} hàng ({verify.res.legacy} hàng cũ chưa có băm).
          </Alert>
        ) : (
          <Alert tone="bad" title="Nhật ký bị can thiệp">
            Nhật ký bị sửa hoặc xoá từ hàng #{verify.res.brokenAt ?? "?"}.
          </Alert>
        ))}

        {recon.err && <Alert tone="warn" title="Không đối soát được">{recon.err}</Alert>}
        {recon.res && (
          <>
            {!recon.res.drift.length && !recon.res.unreadable.length && (
              <Alert tone="ok" title="Chỉ mục khớp chuỗi">
                Chỉ mục khớp chuỗi (đã kiểm {recon.res.checked} văn bằng).
              </Alert>
            )}
            {!!recon.res.drift.length && (
              <Alert tone="bad" title={`${recon.res.drift.length} văn bằng lệch giữa CSDL và chuỗi`}>
                <div className="overflow-x-auto mt-2">
                  <table className="table">
                    <thead><tr><th>Văn bằng</th><th>CSDL</th><th>Chuỗi</th></tr></thead>
                    <tbody>
                      {recon.res.drift.slice(curDriftPage * PAGE_SIZE, (curDriftPage + 1) * PAGE_SIZE).map((d) => (
                        <tr key={d.vcId}>
                          <td><Mono value={d.vcId} /></td>
                          <td>{d.db}</td>
                          <td>{d.chain}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pager page={curDriftPage} pages={driftPages} hasNext={curDriftPage < driftPages - 1} onPage={setDriftPage} />
              </Alert>
            )}
            {!!recon.res.unreadable.length && (
              <Alert tone="warn" title={`${recon.res.unreadable.length} văn bằng không đọc được trên chuỗi`}>
                Đã kiểm {recon.res.checked} văn bằng; các mã sau chưa đối soát được, thử lại sau.
                <ul className="mt-2 space-y-1">
                  {recon.res.unreadable.slice(curUnreadPage * PAGE_SIZE, (curUnreadPage + 1) * PAGE_SIZE).map((id) => <li key={id}><Mono value={id} /></li>)}
                </ul>
                <Pager page={curUnreadPage} pages={unreadPages} hasNext={curUnreadPage < unreadPages - 1} onPage={setUnreadPage} />
              </Alert>
            )}
          </>
        )}
      </div>
    </Section>
  );
}

/**
 * Nhật ký & truy vết.
 *
 * Bảng chính là dòng thời gian; hai panel bên cạnh là bộ lọc theo nhóm hành
 * động và chi tiết của dòng đang chọn. Chi tiết nằm ở panel riêng thay vì mở
 * rộng trong bảng để so sánh được nhiều dòng mà không mất chỗ đang đọc.
 *
 * Bảng `audit_log` từng nằm im trong lược đồ mà **không backend nào ghi vào** —
 * `GET /admin/audit` luôn trả rỗng và chẳng bộ kiểm thử nào phát hiện. Nay cả
 * hai backend cùng ghi với cùng bộ tên hành động.
 */
export default function AuditTab() {
  const filterId = "f-" + useId();
  const [group, setGroup] = useState<AuditGroup | "all">("all");
  const [page, setPage] = useState(0);
  const offset = page * PAGE;
  const [selected, setSelected] = useState<AuditRow | null>(null);

  const audit = useQuery({
    queryKey: ["admin", "audit", offset],
    queryFn: () => api.get<AuditRow[]>(`/admin/audit?limit=${PAGE}&offset=${offset}`),
    enabled: Boolean(session.get()),
  });

  const rows = audit.data ?? [];
  const filtered = group === "all" ? rows : rows.filter((r) => auditMeta(r.action).group === group);

  const counts = rows.reduce<Record<string, number>>((acc, r) => {
    const g = auditMeta(r.action).group;
    acc[g] = (acc[g] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <SplitPane
      side={
        <>
          <div className="sheet p-5">
            <label className="label" htmlFor={filterId}>Nhóm thao tác</label>
            <select id={filterId} className="input" value={group}
              onChange={(e) => { setGroup(e.target.value as AuditGroup | "all"); setPage(0); setSelected(null); }}>
              {AUDIT_GROUPS.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.label} ({g.id === "all" ? rows.length : counts[g.id] ?? 0})
                </option>
              ))}
            </select>
            <p className="mt-1 text-sm text-muted">
              Lọc trong trang đang xem ({rows.length} bản ghi).
            </p>
          </div>

          <IntegrityChecks />

          <Section title="Chi tiết">
            {!selected ? (
              <p className="text-muted">Chọn một dòng trong nhật ký để xem chi tiết.</p>
            ) : (
              <dl className="space-y-3">
                <StackRow label="Hành động">
                  <Badge tone={auditMeta(selected.action).tone}>
                    {auditMeta(selected.action).label}
                  </Badge>
                  <p className="hex mt-1">{selected.action}</p>
                </StackRow>
                <StackRow label="Thời điểm">
                  {new Date(selected.created_at).toLocaleString("vi-VN")}
                </StackRow>
                <StackRow label="Người thực hiện"><Mono value={selected.actor} /></StackRow>
                {selected.target && (
                  <StackRow label="Đối tượng"><Mono value={selected.target} /></StackRow>
                )}
                {selected.detail && (
                  <StackRow label="Dữ liệu kèm theo">
                    <pre className="hex bg-tint rounded-ctrl p-3 whitespace-pre-wrap break-all max-w-full">
                      {JSON.stringify(selected.detail, null, 2)}
                    </pre>
                  </StackRow>
                )}
              </dl>
            )}
          </Section>
        </>
      }
    >
      <Section title="Nhật ký kiểm toán"
        description="Mọi thao tác làm thay đổi trạng thái tin cậy. Cả hai máy chủ đều ghi vào nhật ký này.">
        {audit.isLoading && <Spinner />}
        {!audit.isLoading && !rows.length && (
          <Empty title="Chưa có thao tác nào được ghi nhận"
            hint="Cấp, thu hồi hay tạm ngưng văn bằng sẽ hiện ở đây." />
        )}
        {!audit.isLoading && !!rows.length && !filtered.length && (
          <Alert tone="info">Trang này không có bản ghi nào thuộc nhóm đã chọn.</Alert>
        )}

        {!!filtered.length && (
          <div className="overflow-x-auto">
            <table className="table table-interactive">
              <thead>
                <tr><th>Thời điểm</th><th>Hành động</th><th>Người thực hiện</th><th>Đối tượng</th></tr>
              </thead>
              <tbody>
                {filtered.map((r) => (
                  <tr key={r.id}
                    data-selected={selected?.id === r.id ? "true" : undefined}
                    onClick={() => setSelected(r)}>
                    <td className="whitespace-nowrap">
                      <button type="button" className="btn-quiet text-left"
                        aria-pressed={selected?.id === r.id}
                        onClick={(e) => { e.stopPropagation(); setSelected(r); }}>
                        {new Date(r.created_at).toLocaleString("vi-VN")}
                      </button>
                    </td>
                    <td><Badge tone={auditMeta(r.action).tone}>{auditMeta(r.action).label}</Badge></td>
                    <td><Mono value={r.actor} /></td>
                    <td>{r.target
                      ? <Mono value={r.target} />
                      : <span className="text-muted">Không có</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <Pager page={page} hasNext={rows.length >= PAGE} onPage={(p) => { setPage(p); setSelected(null); }} />
      </Section>
    </SplitPane>
  );
}

/**
 * Dòng nhãn — giá trị xếp dọc cho khung chi tiết hẹp bên cạnh (22rem): `Row` dành 12rem cho nhãn nên
 * địa chỉ và JSON bị tràn viền ở khung này (vòng 140).
 */
function StackRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-sm text-muted">{label}</dt>
      <dd className="mt-0.5 min-w-0 break-words">{children}</dd>
    </div>
  );
}
