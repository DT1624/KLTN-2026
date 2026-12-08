import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../../lib/api";
import { useAuthorityRoot, useMe } from "../../hooks/useChain";
import { Section, Ledger, Spinner, Mono, Alert } from "../../components/ui";
import { StatusBar, MonthlyBars, BarList, ValidityMeter, type MonthPoint } from "../../components/charts";

interface Analytics {
  credentials: {
    active: number; suspended: number; expired: number; revoked: number; total: number;
    byMonth: MonthPoint[];
    byType: { vcType: number; label: string; count: number }[];
  };
  topIssuers: { did: string; label: string | null; count: number }[];
  verifications: { total: number; valid: number };
}

/** {đang hoạt động, tổng, theo trạng thái}; null = không đọc được chuỗi. */
export type RosterSummary = { active: number; total: number; byStatus: Record<string, number> } | null;

export interface Overview {
  onChain: { admins: number; issuers: number; rootAdmin: string | null };
  inApp: Record<string, number>;
  issuerDrift: number;
  roster?: { admins: RosterSummary; issuers: RosterSummary; dids: RosterSummary };
}

/** Tổng quan: số liệu trên chuỗi đối chiếu với chỉ mục ứng dụng, và tình trạng ví đang dùng. */
export default function OverviewTab() {
  const me = useMe();
  const root = useAuthorityRoot();
  const ov = useQuery({
    queryKey: ["admin", "overview"],
    queryFn: () => api.get<Overview>("/admin/overview"),
  });
  const stats = useQuery({
    queryKey: ["admin", "analytics"],
    queryFn: () => api.get<Analytics>("/admin/analytics"),
  });
  if (ov.isLoading) return <Spinner label="Đang tải bảng điều khiển…" />;

  const on = me.data?.onChain;

  return (
    <div className="space-y-6">
      {on && !on.isActiveAdmin && !root.data?.callerIsRoot && (
        <Alert tone="bad" title="Ví này chưa có quyền quản trị viên trên chuỗi">
          Bạn xem được số liệu, nhưng mọi nút ký giao dịch ở các tab khác sẽ bị sổ đăng ký trên chuỗi
          từ chối. Ví này chưa được quản trị gốc cấp quyền quản trị viên trên chuỗi.
        </Alert>
      )}
      {on && !on.hasActiveDid && (
        <Alert tone="warn" title="Ví này chưa đăng ký DID">
          Mọi thao tác quản trị đều đòi DID còn hoạt động. Sang{" "}
          <Link className="link" to="/account">trang Danh tính và phí giao dịch</Link> để đăng ký trước.
        </Alert>
      )}

      {ov.data && <RosterLedger roster={ov.data.roster} isRoot={!!root.data?.callerIsRoot} />}

      {stats.data && (
        <div className="grid lg:grid-cols-2 gap-4">
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold">Văn bằng cấp theo tháng</h3>
            <p className="text-sm text-muted mb-3">Tổng {stats.data.credentials.total} văn bằng trong hệ thống</p>
            <MonthlyBars data={stats.data.credentials.byMonth} />
          </div>
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold mb-3">Kết quả xác minh</h3>
            <ValidityMeter {...stats.data.verifications} />
          </div>
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold mb-3">Tình trạng văn bằng</h3>
            <StatusBar counts={stats.data.credentials} />
            <div className="mt-6">
              <BarList items={stats.data.credentials.byType.map((t) => ({ key: String(t.vcType), label: t.label, count: t.count }))} />
            </div>
          </div>
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold mb-3">Đơn vị cấp nhiều nhất</h3>
            <BarList empty="Chưa đơn vị nào cấp văn bằng."
              items={stats.data.topIssuers.map((i) => ({ key: i.did, label: i.label ?? i.did, count: i.count }))} />
          </div>
        </div>
      )}

      <Section title="Quản trị gốc"
        description="Địa chỉ giữ quyền cao nhất. Chỉ địa chỉ này cấp và thu hồi được quyền quản trị viên.">
        {root.data?.rootAdmin
          ? <Mono value={root.data.rootAdmin} />
          : <p className="text-sm text-muted">Không đọc được (chế độ không nối chuỗi)</p>}
        {root.data?.pendingRoot && (
          <div className="mt-3">
            <Alert tone="warn" title="Đang có đề cử chuyển quyền gốc">
              <Mono value={root.data.pendingRoot} />
              <p className="mt-1">Quyền chưa đổi cho tới khi chính địa chỉ đó ký nhận.</p>
            </Alert>
          </div>
        )}
        {root.data?.callerIsRoot && (
          <div className="mt-4">
            <Link className="btn-secondary" to="/root">Mở trang quản trị gốc</Link>
          </div>
        )}
      </Section>

    </div>
  );
}

/**
 * Số liệu vai trò và DID theo trạng thái THẬT trên chuỗi (vòng 140). Trước đây ô "trên chuỗi" là bộ đếm
 * từng cấp (không giảm khi thu hồi) đặt cạnh số ghi danh trong ứng dụng, kèm cảnh báo "lệch" giải thích
 * sai nguyên nhân. Quản trị viên chỉ hiện với quản trị gốc (admin không quản lý admin khác).
 */
function RosterLedger({ roster, isRoot }: { roster: Overview["roster"]; isRoot: boolean }) {
  const fmt = (s: RosterSummary | undefined) => (s ? s.active : "—");
  const hint = (s: RosterSummary | undefined, parts: [string, string][], totalWord: string) => {
    if (!s) return "Chuỗi không trả lời; thử lại sau.";
    const rest = parts.map(([k, l]) => (s.byStatus[k] ? `${s.byStatus[k]} ${l}` : "")).filter(Boolean);
    return `${totalWord} ${s.total}` + (rest.length ? ` · ${rest.join(" · ")}` : "");
  };
  const items = [
    ...(isRoot ? [{
      label: "Quản trị viên đang hoạt động",
      value: fmt(roster?.admins),
      hint: hint(roster?.admins, [["revoked", "đã thu hồi"], ["did_inactive", "DID bị khoá"]], "Từng được cấp:"),
    }] : []),
    {
      label: "Đơn vị cấp bằng đang hoạt động",
      value: fmt(roster?.issuers),
      hint: hint(roster?.issuers, [["suspended", "tạm ngưng"], ["expired", "hết hạn"], ["parent_lost", "mất quyền theo đơn vị uỷ quyền"], ["did_inactive", "DID bị khoá"], ["revoked", "đã thu hồi"]], "Từng được phê duyệt:"),
    },
    {
      label: "DID đang hoạt động",
      value: fmt(roster?.dids),
      hint: hint(roster?.dids, [["suspended", "bị khoá"], ["revoked", "đã thu hồi"]], "Tổng trên chuỗi:"),
    },
  ];
  return (
    <div className="space-y-3">
      <Ledger items={items} />
      <p className="text-sm text-muted">
        Đọc trực tiếp từ chuỗi. Danh sách đầy đủ, lọc theo trạng thái: tab{" "}
        <Link className="link" to="/admin?tab=cap-bang">Đơn vị cấp bằng</Link>, tab{" "}
        <Link className="link" to="/admin?tab=danh-tinh">Danh tính</Link>
        {isRoot && <>, trang <Link className="link" to="/root">Quản trị gốc</Link></>}.
      </p>
    </div>
  );
}
