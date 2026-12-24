import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { useLocation, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useWallet } from "../hooks/useWallet";
import { useAuthorityRoot } from "../hooks/useChain";
import { useTitle } from "../hooks/useTitle";
import { normalizeAddress } from "../lib/bcs";
import { parsePrefill, TEMPLATES } from "../lib/council";
import { readMembers, readQueue } from "../lib/councilChain";
import { useRoster, type RosterRole } from "../lib/roster";
import { Section, Alert, Mono, Spinner, Row } from "../components/ui";
import Rosette from "../components/Rosette";
import { TabBar, TabPanel, useTabs } from "../components/Tabs";
import { RoleRosterTable } from "../components/RosterView";
import CouncilForm, { type CouncilDraft } from "../components/CouncilForm";
import ChainAlertBanner from "../components/ChainAlertBanner";
import MonitorTab from "./admin/MonitorTab";
import CouncilQueue, { type ExecResult } from "../components/CouncilQueue";

const safeNorm = (a: string | null | undefined): string | null => {
  if (!a) return null;
  try { return normalizeAddress(a); } catch { return null; }
};

function PageHead({ children }: { children?: ReactNode }) {
  return (
    <header>
      <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">Hội đồng</h1>
      {children}
    </header>
  );
}

/**
 * HỘI ĐỒNG GỐC. Quyền root của gói v3 thuộc một tài khoản đa chữ ký (k trên n thành viên): mọi việc của root
 * (cấp/thu hồi quản trị viên, thu hồi DID và lô văn bằng, phê duyệt có quyền uỷ quyền, cửa sổ bất tín nhiệm, chuyển root…)
 * đi qua đề xuất → phiếu → thực thi. Chuỗi là nguồn sự thật: trang đọc hàng đợi thẳng từ chuỗi.
 *
 * Root còn là ví đơn (chưa chuyển cho Hội đồng): các mẫu ký và thực hiện trực tiếp, không có hàng đợi.
 * `?multisig=<địa chỉ>` mở hội đồng MỚI đang được đề cử (chưa là root) để đề xuất và thực thi `accept_root`.
 * `?action=<mẫu>&args=<JSON>` điền sẵn biểu mẫu (xem `parsePrefill`).
 */
export default function Council() {
  useTitle("Hội đồng");
  const { wallet } = useWallet();
  const root = useAuthorityRoot();
  const loc = useLocation();
  const [params] = useSearchParams();
  const sub = useTabs([
    { id: "cho", label: "Đề xuất chờ" },
    { id: "tao", label: "Tạo đề xuất" },
    { id: "quan-tri-vien", label: "Quản trị viên" },
    { id: "giam-sat", label: "Giám sát" },
  ], "muc");
  const [prefill] = useState(() => parsePrefill(loc.search));
  const [draft, setDraft] = useState<CouncilDraft | null>(prefill ? { ...prefill, n: 0 } : null);
  const [status, setStatus] = useState("active");
  const [page, setPage] = useState(0);
  // Kết quả thực thi ở cấp trang: thẻ đề xuất biến mất khi hàng đợi làm mới, nên kết quả không đặt trong thẻ.
  const [result, setResult] = useState<ExecResult | null>(null);
  // Tuyến roster/admins chỉ dành cho quản trị: người ngoài Hội đồng không được gây 403 ở đây.
  const roster = useRoster<RosterRole>("admins", status, page, undefined, !!root.data?.isOwner || !!root.data?.callerIsRoot);

  const me = safeNorm(wallet?.address);
  const rootAddr = safeNorm(root.data?.root ?? root.data?.rootAdmin);
  const targetParam = safeNorm(params.get("multisig"));
  const pendingMode = targetParam !== null && targetParam !== rootAddr;

  const members = useQuery({
    queryKey: ["council", "members", targetParam],
    queryFn: () => readMembers(targetParam!),
    enabled: pendingMode, retry: false,
  });

  const owners = pendingMode ? members.data?.owners ?? null : root.data?.owners ?? null;
  const threshold = pendingMode ? members.data?.threshold ?? null : root.data?.threshold ?? null;
  const isOwner = pendingMode ? !!me && !!owners?.includes(me) : !!root.data?.isOwner;
  const solo = !pendingMode && !!root.data?.callerIsRoot && (owners === null || threshold === null);
  const multisig = pendingMode ? targetParam : (!solo && owners && threshold !== null ? rootAddr : null);
  const authorized = pendingMode ? isOwner : isOwner || !!root.data?.callerIsRoot;

  const queue = useQuery({
    queryKey: ["council", "queue", multisig],
    queryFn: () => readQueue(multisig!),
    // 20 s: phiếu của thành viên khác phải hiện nhanh, nút Thực thi chờ nó.
    enabled: !!multisig && authorized, retry: false, refetchInterval: 20_000, refetchIntervalInBackground: false,
  });

  // Vào từ liên kết sâu thì mở thẳng thẻ "Tạo đề xuất" (một lần).
  const jumped = useRef(false);
  useEffect(() => {
    if (prefill && !jumped.current && !params.get("muc")) { jumped.current = true; sub.select("tao"); }
  }, [prefill, params, sub]);

  if (root.isLoading || (pendingMode && members.isLoading)) {
    return <div className="space-y-6"><PageHead /><Spinner label="Đang đọc Hội đồng…" /></div>;
  }

  if (!authorized) {
    return (
      <div className="space-y-6">
        <PageHead />
        <Alert tone="bad" title="Trang này chỉ dành cho thành viên Hội đồng">
          Ví đang mở không thuộc Hội đồng gốc trên chuỗi.
          {rootAddr && <p className="mt-2">Hội đồng gốc hiện tại: <Mono value={rootAddr} /></p>}
          {pendingMode && members.isError && <p className="mt-2">Không đọc được thành viên của địa chỉ này (có thể không phải tài khoản đa chữ ký).</p>}
        </Alert>
      </div>
    );
  }

  const allowed = pendingMode
    ? ["accept_root"]
    : TEMPLATES.filter((t) => t.key !== "accept_root").map((t) => t.key);
  const shown = pendingMode ? multisig : rootAddr;

  const rosterAction = (key: string, address: string) => {
    setDraft({ key, values: { address }, n: Date.now() });
    sub.select("tao");
  };

  const tabs = [
    ...(multisig ? [{ id: "cho", label: "Đề xuất chờ", count: queue.data?.items.length }] : []),
    { id: "tao", label: "Tạo đề xuất" },
    ...(pendingMode ? [] : [{ id: "quan-tri-vien", label: "Quản trị viên" }, { id: "giam-sat", label: "Giám sát" }]),
  ];
  const active = tabs.some((t) => t.id === sub.active) ? sub.active : tabs[0]!.id;

  return (
    <div className="space-y-6">
      <PageHead>
        <p className="text-muted max-w-prose mt-2">
          Việc của quản trị gốc cần đủ phiếu thuận của thành viên. Mỗi lượt bỏ phiếu và thực thi do chính ví của bạn ký.
        </p>
      </PageHead>

      <Section title={pendingMode ? "Hội đồng mới (đang được đề cử)" : "Hội đồng gốc"}>
        <div className="flex flex-wrap items-start gap-5">
          {shown && <Rosette seed={shown} size={64} />}
          <dl className="grid gap-y-3 flex-1 min-w-0">
            <Row label="Địa chỉ">{shown ? <Mono value={shown} /> : "Chưa có"}</Row>
            <Row label="Ngưỡng">
              {threshold !== null && owners ? `${threshold} trên ${owners.length} thành viên` : <span className="text-muted">Không có</span>}
            </Row>
            {owners && (
              <Row label="Thành viên">
                <ul className="space-y-1">
                  {owners.map((o) => (
                    <li key={o} className="flex flex-wrap items-center gap-2">
                      <Mono value={o} />{o === me && <span className="chip bg-primary-soft text-primary">Bạn</span>}
                    </li>
                  ))}
                </ul>
              </Row>
            )}
            {!pendingMode && (
              <Row label="Đang đề cử">
                {root.data?.pendingRoot ? <Mono value={root.data.pendingRoot} /> : <span className="text-muted">Không có</span>}
              </Row>
            )}
            <Row label="Nguồn dữ liệu">{root.data?.source === "chain" ? "Đọc trực tiếp từ chuỗi" : "Chỉ mục cơ sở dữ liệu"}</Row>
          </dl>
        </div>
      </Section>

      {solo && (
        <Alert tone="info" title="Root còn là ví đơn — chưa chuyển cho Hội đồng">
          Quyền gốc đang do một ví nắm, nên không có đề xuất hay phiếu: mọi việc dưới đây do ví của bạn ký và thực hiện ngay.
          Muốn chuyển cho Hội đồng, hãy đề cử địa chỉ tài khoản đa chữ ký mới ở “Đề cử quản trị gốc mới”; Hội đồng mới tự ký nhận.
        </Alert>
      )}
      {pendingMode && (
        <Alert tone="warn" title="Hội đồng này chưa là quản trị gốc">
          Chỉ việc nhận quyền gốc làm được ở đây. Quyền chỉ chuyển sang khi đề xuất “Nhận quyền quản trị gốc” đủ phiếu và được thực thi.
        </Alert>
      )}
      {multisig && queue.isError && (
        <Alert tone="bad" title="Không đọc được hàng đợi đề xuất">{(queue.error as Error).message}</Alert>
      )}

      {result && (
        <Alert tone={result.tone} title={result.title}>
          <p className="break-all">{result.text}</p>
          <div className="mt-3">
            <button type="button" className="btn-quiet" onClick={() => setResult(null)}>Đóng</button>
          </div>
        </Alert>
      )}

      <TabBar tabs={tabs} active={active} onSelect={sub.select} />
      {active === "cho" && multisig && threshold !== null && (
        <TabPanel id="cho">
          {queue.isLoading ? <Spinner label="Đang đọc hàng đợi từ chuỗi…" />
            : queue.data ? <CouncilQueue multisig={multisig} threshold={threshold} me={isOwner ? me : null} data={queue.data} onResult={setResult} />
              : null}
        </TabPanel>
      )}
      {active === "tao" && (
        <TabPanel id="tao">
          <CouncilForm key={draft?.n ?? 0} multisig={multisig} allowed={allowed} draft={draft} />
        </TabPanel>
      )}
      {active === "quan-tri-vien" && !pendingMode && (
        <TabPanel id="quan-tri-vien">
          <Section title="Quản trị viên"
            description="Mọi địa chỉ từng được cấp quyền quản trị viên, kèm trạng thái thật trên chuỗi. Nút ở mỗi dòng mở đề xuất điền sẵn.">
            <RoleRosterTable kind="admins" q={roster} status={status} onStatus={(s) => { setStatus(s); setPage(0); }}
              page={page} onPage={setPage}
              emptyHint="Cấp quyền cho quản trị viên ở thẻ “Tạo đề xuất”."
              actions={(r) => r.status === "active" ? (
                <span className="inline-flex gap-2">
                  <button type="button" className="btn-quiet" onClick={() => rosterAction("suspend_admin", r.address)}>Tạm ngưng</button>
                  <button type="button" className="btn-quiet text-son" onClick={() => rosterAction("revoke_admin", r.address)}>Thu hồi</button>
                </span>
              ) : r.status === "suspended" ? (
                <span className="inline-flex gap-2">
                  <button type="button" className="btn-quiet" onClick={() => rosterAction("reactivate_admin", r.address)}>Kích hoạt lại</button>
                  <button type="button" className="btn-quiet text-son" onClick={() => rosterAction("revoke_admin", r.address)}>Thu hồi</button>
                </span>
              ) : null} />
          </Section>
        </TabPanel>
      )}
      {/* Cùng số liệu với tab Giám sát của trang Quản trị: dịch vụ cho cả quản trị viên lẫn thành viên hội đồng đọc. */}
      {active === "giam-sat" && !pendingMode && (
        <TabPanel id="giam-sat">
          <div className="space-y-4">
            <div id="canh-bao" tabIndex={-1} className="empty:hidden">
              <ChainAlertBanner scope="council" />
            </div>
            <MonitorTab />
          </div>
        </TabPanel>
      )}
    </div>
  );
}
