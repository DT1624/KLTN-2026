import type { ReactNode } from "react";
import { Badge, Mono, Spinner, Empty, Alert } from "./ui";
import Pager from "./Pager";
import { PAGE_SIZE } from "../lib/pageSize";
import { maskLabel } from "../lib/constants";
import {
  ROSTER_STATUS, statusDef, fmtUnix,
  type RosterKind, type RosterRole, type RosterDid, type RosterPage,
} from "../lib/roster";
import type { UseQueryResult } from "@tanstack/react-query";

/**
 * Bộ lọc trạng thái: mỗi nút một trạng thái kèm số đếm (đọc từ chuỗi), thêm "Tất cả".
 * Nút có aria-pressed để trình đọc màn hình biết đang lọc gì.
 */
export function StatusFilter({ kind, value, counts, onChange }: {
  kind: RosterKind;
  value: string;
  counts?: Record<string, number>;
  onChange: (s: string) => void;
}) {
  const opts = [...ROSTER_STATUS[kind], { id: "all", label: "Tất cả", tone: "muted" as const }];
  return (
    <div className="flex flex-wrap gap-2" role="group" aria-label="Lọc theo trạng thái">
      {opts.map((o) => {
        const n = counts?.[o.id];
        const on = value === o.id;
        return (
          <button key={o.id} type="button" aria-pressed={on} onClick={() => onChange(o.id)}
            className={`chip text-sm border ${on ? "bg-primary-soft text-primary border-primary font-semibold" : "bg-paper text-ink-2 border-rule hover:border-primary"}`}>
            {o.label}
            {n !== undefined && <span className="ml-1.5 tabular-nums">{n}</span>}
          </button>
        );
      })}
    </div>
  );
}

export function RosterStatusBadge({ kind, status }: { kind: RosterKind; status: string }) {
  const d = statusDef(kind, status);
  return <Badge tone={d.tone}>{d.label}</Badge>;
}

/** Khung chung: bộ lọc + trạng thái tải/lỗi/rỗng + bảng + phân trang. */
function RosterFrame<T>({ kind, q, status, onStatus, page, onPage, emptyHint, children }: {
  kind: RosterKind;
  q: UseQueryResult<RosterPage<T>>;
  status: string;
  onStatus: (s: string) => void;
  page: number;
  onPage: (p: number) => void;
  emptyHint?: string;
  children: (items: T[]) => ReactNode;
}) {
  const data = q.data;
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : undefined;
  return (
    <div className="space-y-4">
      <StatusFilter kind={kind} value={status} counts={data?.counts} onChange={onStatus} />
      {q.isLoading && <Spinner label="Đang đọc danh sách trên chuỗi…" />}
      {q.isError && (
        <Alert tone="bad" title="Không đọc được danh sách trên chuỗi">
          {(q.error as Error).message}. Thử lại sau ít phút; danh sách không hiện thiếu để tránh hiểu nhầm.
        </Alert>
      )}
      {data && data.items.length === 0 && page === 0 && (
        <Empty title={status === "all" ? "Danh sách trống" : `Không có mục nào ở trạng thái "${statusDef(kind, status).label}"`}
          hint={emptyHint} />
      )}
      {data && data.items.length === 0 && page > 0 && <Alert tone="info">Không còn mục nào ở trang này.</Alert>}
      {data && data.items.length > 0 && (
        <>
          <p className="text-sm text-muted">{data.total} mục{status === "all" ? "" : ` ở trạng thái "${statusDef(kind, status).label}"`}, sắp theo thời điểm mới nhất.</p>
          {children(data.items)}
        </>
      )}
      <Pager page={page} pages={pages} hasNext={!!data && (page + 1) * PAGE_SIZE < data.total} onPage={onPage} />
    </div>
  );
}

/** Ô tên: tên trong ứng dụng (hoặc nhãn "chưa ghi danh") + địa chỉ rút gọn. */
function NameCell({ label, registered, address }: { label: string; registered: boolean; address: string }) {
  return (
    <div className="min-w-0">
      {registered && label
        ? <div className="font-semibold">{label}</div>
        : <div className="text-muted italic">Chưa ghi danh trong ứng dụng</div>}
      <Mono value={address} />
    </div>
  );
}

/** Ô trạng thái: nhãn + lý do / hạn / giải thích. */
function StatusCell({ kind, r }: { kind: RosterKind; r: RosterRole }) {
  const d = statusDef(kind, r.status);
  return (
    <div className="space-y-1 min-w-0">
      <RosterStatusBadge kind={kind} status={r.status} />
      {r.reason && <div className="text-sm break-words">Lý do: {r.reason}</div>}
      {r.status !== "active" && r.statusUpdatedAt > 0 && <div className="text-sm text-muted">Từ {fmtUnix(r.statusUpdatedAt)}</div>}
      {r.expiresAt > 0 && <div className="text-sm text-muted">Hạn: {fmtUnix(r.expiresAt, true)}</div>}
      {d.hint && r.status === "parent_lost" && <div className="text-sm text-muted">{d.hint}</div>}
    </div>
  );
}

export function RoleRosterTable({ kind, q, status, onStatus, page, onPage, emptyHint, actions }: {
  kind: "issuers" | "admins";
  q: UseQueryResult<RosterPage<RosterRole>>;
  status: string;
  onStatus: (s: string) => void;
  page: number;
  onPage: (p: number) => void;
  emptyHint?: string;
  /** Nút thao tác của một dòng (không truyền = bảng chỉ xem). */
  actions?: (r: RosterRole) => ReactNode;
}) {
  return (
    <RosterFrame kind={kind} q={q} status={status} onStatus={onStatus} page={page} onPage={onPage} emptyHint={emptyHint}>
      {(items) => (
        // relative: chữ sr-only (absolute) trong bảng không thoát khung cuộn làm trang tràn ngang (vòng 140, đo ở 390px)
        <div className="relative overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th>{kind === "issuers" ? "Đơn vị" : "Quản trị viên"}</th>
                <th>Trạng thái trên chuỗi</th>
                {kind === "issuers" && <th>Loại văn bằng</th>}
                <th>Người cấp quyền</th>
                {actions && <th><span className="sr-only">Thao tác</span></th>}
              </tr>
            </thead>
            <tbody>
              {items.map((r) => (
                <tr key={r.address}>
                  <td><NameCell label={r.label} registered={r.registered} address={r.address} /></td>
                  <td><StatusCell kind={kind} r={r} /></td>
                  {kind === "issuers" && <td className="text-sm">{maskLabel(r.vcTypeMask)}</td>}
                  <td className="text-sm">
                    {r.approvedByLabel ? <div>{r.approvedByLabel}</div> : null}
                    <Mono value={r.approvedBy} />
                    <div className="text-muted">{fmtUnix(r.approvedAt)}</div>
                  </td>
                  {actions && <td className="text-right whitespace-nowrap">{actions(r)}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </RosterFrame>
  );
}

export function DidRosterTable({ q, status, onStatus, page, onPage }: {
  q: UseQueryResult<RosterPage<RosterDid>>;
  status: string;
  onStatus: (s: string) => void;
  page: number;
  onPage: (p: number) => void;
}) {
  const roleName: Record<string, string> = { root: "Quản trị gốc", admin: "Quản trị viên", issuer: "Đơn vị cấp bằng", holder: "Tài khoản" };
  return (
    <RosterFrame kind="dids" q={q} status={status} onStatus={onStatus} page={page} onPage={onPage}>
      {(items) => (
        // relative: chữ sr-only (absolute) trong bảng không thoát khung cuộn làm trang tràn ngang (vòng 140, đo ở 390px)
        <div className="relative overflow-x-auto">
          <table className="table">
            <thead>
              <tr><th>Chủ DID</th><th>DID</th><th>Trạng thái</th><th>Tạo lúc</th></tr>
            </thead>
            <tbody>
              {items.map((d) => (
                <tr key={d.owner}>
                  <td>
                    <NameCell label={d.label} registered={d.registered} address={d.owner} />
                    {d.registered && d.role && <div className="text-sm text-muted">{roleName[d.role] ?? d.role}</div>}
                  </td>
                  <td><Mono value={d.did} /></td>
                  <td><RosterStatusBadge kind="dids" status={d.status} /></td>
                  <td className="text-sm">{fmtUnix(d.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </RosterFrame>
  );
}
