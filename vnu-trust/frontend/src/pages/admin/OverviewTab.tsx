import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, session } from "../../lib/api";
import { useAuthorityRoot, useMe } from "../../hooks/useChain";
import { Section, Ledger, Spinner, Mono, Alert } from "../../components/ui";
import { StatusBar, MonthlyBars, BarList, ValidityMeter, type MonthPoint } from "../../components/charts";

interface Analytics {
  credentials: {
    active: number; suspended: number; expired: number; revoked: number; total: number;
    byMonth: MonthPoint[];
    byType: { vcType: number; label: string; count: number }[];
  };
  topIssuers: { did: string; label: string | null; count: number; revoked?: number; suspended?: number }[];
  verifications: { total: number; valid: number };
}

/** {đang hoạt động, tổng, theo trạng thái}; null = không đọc được chuỗi. */
export type RosterSummary = { active: number; total: number; byStatus: Record<string, number>; expiringSoon?: number } | null;

export interface Overview {
  /** get_overview (một lời gọi): admins/issuers = tổng ba trạng thái (đang hoạt động + tạm ngưng + thu hồi), active* = đang hoạt động. */
  onChain: { admins: number; issuers: number; rootAdmin: string | null; activeAdmins?: number; activeIssuers?: number; rosterVersion?: number };
  inApp: Record<string, number>;
  issuerDrift: number;
  roster?: { admins: RosterSummary; issuers: RosterSummary; dids: RosterSummary };
}

/** Tổng quan: số liệu trên chuỗi đối chiếu với chỉ mục ứng dụng, và tình trạng ví đang dùng. */
export default function OverviewTab() {
  const me = useMe();
  const root = useAuthorityRoot();
  const council = root.data;
  // Thành viên hội đồng (root = multisig) hoặc root còn là ví đơn: xem được danh sách quản trị viên và vào trang Hội đồng.
  const isCouncil = !!council?.isOwner || !!council?.callerIsRoot;
  const ov = useQuery({
    queryKey: ["admin", "overview"],
    queryFn: () => api.get<Overview>("/admin/overview"),
    enabled: Boolean(session.get()),
  });
  const stats = useQuery({
    queryKey: ["admin", "analytics"],
    queryFn: () => api.get<Analytics>("/admin/analytics"),
    enabled: Boolean(session.get()),
  });
  if (ov.isLoading) return <Spinner label="Đang tải bảng điều khiển…" />;

  const on = me.data?.onChain;

  return (
    <div className="space-y-6">
      {on && !on.isActiveAdmin && !isCouncil && (
        <Alert tone="bad" title="Ví này chưa có quyền quản trị viên trên chuỗi">
          Bạn xem được số liệu, nhưng mọi nút ký giao dịch ở các tab khác sẽ bị sổ đăng ký trên chuỗi
          từ chối. Ví này chưa được Hội đồng gốc cấp quyền quản trị viên trên chuỗi, hoặc đang bị tạm ngưng.
        </Alert>
      )}
      {on && !on.hasActiveDid && (
        <Alert tone="warn" title="Ví này chưa đăng ký DID">
          Mọi thao tác quản trị đều đòi DID còn hoạt động. Sang{" "}
          <Link className="link" to="/account">trang Danh tính và phí giao dịch</Link> để đăng ký trước.
        </Alert>
      )}

      {ov.data && <RosterLedger roster={ov.data.roster} isRoot={isCouncil} />}

      {ov.data && <TodoBlock roster={ov.data.roster} />}

      {stats.data && (
        <div className="space-y-3">
        <div className="grid lg:grid-cols-2 gap-4">
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold">Văn bằng cấp theo tháng</h3>
            <p className="text-sm text-muted mb-3">Tổng {stats.data.credentials.total.toLocaleString("vi-VN")} văn bằng trong hệ thống</p>
            <MonthlyBars data={stats.data.credentials.byMonth} />
          </div>
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold mb-3">Lượt xác minh được ghi nhận</h3>
            <ValidityMeter {...stats.data.verifications} countFirst />
            <p className="mt-3 text-sm text-muted">
              Chỉ tính lượt bên xác minh đã đăng nhập mở liên kết chia sẻ; kết luận do máy chủ tính, chỉ để tham khảo.
            </p>
          </div>
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold mb-3">Tình trạng văn bằng</h3>
            <StatusBar counts={stats.data.credentials} />
            <h4 className="mt-6 mb-3 text-sm font-semibold text-ink">Theo loại văn bằng</h4>
            <BarList items={stats.data.credentials.byType.map((t) => ({ key: String(t.vcType), label: t.label, count: t.count }))} />
          </div>
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold mb-3">Đơn vị cấp nhiều văn bằng nhất</h3>
            <BarList empty="Chưa đơn vị nào cấp văn bằng."
              items={stats.data.topIssuers.map((i) => ({
                key: i.did,
                label: (i.label ?? i.did) + (i.revoked ? ` · ${i.revoked.toLocaleString("vi-VN")} thu hồi` : ""),
                count: i.count,
              }))} />
          </div>
        </div>
        <p className="text-sm text-muted">Số liệu theo chỉ mục dịch vụ; trạng thái từng văn bằng trong danh sách đọc từ chuỗi; chưa gồm trạng thái tạm giữ cả lô.</p>
        </div>
      )}

      <Section title="Hội đồng gốc"
        description="Địa chỉ giữ quyền cao nhất là tài khoản đa chữ ký của Hội đồng. Chỉ Hội đồng cấp, kích hoạt lại và thu hồi quản trị viên, và thu hồi văn bằng, DID.">
        {root.data?.rootAdmin
          ? <Mono value={root.data.rootAdmin} />
          : <p className="text-sm text-muted">Không đọc được (chế độ không nối chuỗi)</p>}
        {council?.owners && council.threshold != null && (
          <p className="mt-2 text-sm text-muted">
            Cần {council.threshold} trên {council.owners.length} thành viên đồng ý cho mỗi quyết định.
          </p>
        )}
        {root.data?.pendingRoot && (
          <div className="mt-3">
            <Alert tone="warn" title="Đang có đề cử chuyển quyền gốc">
              <Mono value={root.data.pendingRoot} />
              <p className="mt-1">Quyền chưa đổi cho tới khi chính địa chỉ đó ký nhận.</p>
            </Alert>
          </div>
        )}
        {isCouncil && (
          <div className="mt-4">
            <Link className="btn-secondary" to="/council">Mở trang Hội đồng</Link>
          </div>
        )}
      </Section>

    </div>
  );
}

/**
 * Khối "Cần xử lý": chỉ liệt kê dòng có số > 0, lấy từ ảnh chụp danh sách đơn vị cấp đã có (không thêm lời gọi chuỗi).
 * Cố ý KHÔNG dùng <dl>/Ledger để số thẻ trong RosterLedger không đổi.
 */
function TodoBlock({ roster }: { roster: Overview["roster"] }) {
  const s = roster?.issuers;
  const lines = [
    { n: s?.expiringSoon ?? 0, text: "đơn vị sắp hết hạn uỷ quyền (≤ 30 ngày)" },
    { n: s?.byStatus?.suspended ?? 0, text: "đơn vị đang tạm ngưng" },
    { n: s?.byStatus?.parent_lost ?? 0, text: "đơn vị mất quyền theo đơn vị uỷ quyền" },
  ].filter((l) => l.n > 0);
  return (
    <Section title="Cần xử lý">
      {lines.length === 0 ? <p className="text-sm text-muted">Không có việc cần xử lý.</p> : (
        <ul className="space-y-1.5">
          {lines.map((l) => (
            <li key={l.text}>
              <Link className="link" to="/admin?tab=cap-bang">{l.n.toLocaleString("vi-VN")} {l.text}</Link>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

/**
 * Số liệu vai trò và DID theo trạng thái THẬT trên chuỗi (vòng 140). Trước đây ô "trên chuỗi" là bộ đếm
 * từng cấp (không giảm khi thu hồi) đặt cạnh số ghi danh trong ứng dụng, kèm cảnh báo "lệch" giải thích
 * sai nguyên nhân. Danh sách quản trị viên chỉ hiện với Hội đồng (tuyến roster/admins chỉ hội đồng đọc được).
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
        {isRoot && <>, trang <Link className="link" to="/council">Hội đồng</Link></>}.
      </p>
    </div>
  );
}
