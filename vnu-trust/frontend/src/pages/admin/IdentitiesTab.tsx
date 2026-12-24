import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, type ResolvedDid } from "../../lib/api";
import { maskLabel } from "../../lib/constants";
import { useAuthorityRoot, useChainTx } from "../../hooks/useChain";
import { useWallet } from "../../hooks/useWallet";
import { ENTRY, reasonBody } from "../../lib/chain";
import ReasonSelect from "../../components/ReasonSelect";
import CouncilNote from "../../components/CouncilNote";
import {
  Card, Section, Alert, Mono, Badge, Field, Row,
  DidStatusBadge, RoleStatusBadge, roleLabel,
} from "../../components/ui";
import TxProgress, { SignSheet } from "../../components/ChainTx";
import Rosette from "../../components/Rosette";
import DidProfileView from "../../components/DidProfileView";
import { normAddress } from "../../lib/didProfile";
import { TabBar, TabPanel, useTabs } from "../../components/Tabs";
import { DidRosterTable } from "../../components/RosterView";
import { useRoster, type RosterDid } from "../../lib/roster";

export interface RoleSnapshot {
  address: string;
  isActiveAdmin: boolean;
  isActiveIssuer: boolean;
  canDelegate: boolean;
  role: {
    approvedBy: string; vcTypeMask: number; delegationVcCid: string;
    delegationVcHash: string; expiresAt: number; status: string;
  } | null;
  appRole: string | null;
  appLabel: string | null;
  liveCredentials: { issued: number; held?: number | null };
  source: string;
  /** v3 (docs/API.md, GET /admin/authority/role/{address}): từ MỘT lời gọi get_identity. */
  isRoot?: boolean;
  adminStatus?: string;
  issuerStatus?: string;
}

/**
 * Tra cứu danh tính: quyền thật của một địa chỉ và tài liệu DID của nó.
 *
 * Đây là chỗ nhìn ra chỗ lệch giữa vai trò **khai trong ứng dụng** và quyền
 * **thật trên chuỗi** — hai thứ hoàn toàn có thể khác nhau, vì ai cũng tự đăng
 * ký vai trò được khi tạo ví, còn quyền thì phải do hợp đồng cấp.
 */
export default function IdentitiesTab() {
  const sub = useTabs([
    { id: "ds-did", label: "Danh sách DID" },
    { id: "kiem-duyet", label: "Kiểm duyệt DID" },
    { id: "quan-tri-vien", label: "Quản trị viên" },
    { id: "tra-cuu", label: "Tra cứu" },
    { id: "chuyen-vi", label: "Chuyển ví" },
  ], "muc");
  return (
    <div className="space-y-6">
      <TabBar tabs={sub.visible} active={sub.active} onSelect={sub.select} />
      {sub.active === "ds-did" && <TabPanel id="ds-did"><DidList /></TabPanel>}
      {sub.active === "kiem-duyet" && <TabPanel id="kiem-duyet"><ModerateDidCard /></TabPanel>}
      {sub.active === "quan-tri-vien" && <TabPanel id="quan-tri-vien"><SuspendAdminCard /></TabPanel>}
      {sub.active === "tra-cuu" && <TabPanel id="tra-cuu"><div className="space-y-6"><CheckAddressCard /><ResolveDidCard /></div></TabPanel>}
      {sub.active === "chuyen-vi" && <TabPanel id="chuyen-vi"><MigrationCard /></TabPanel>}
    </div>
  );
}

/** Mọi DID trên chuỗi (get_dids_paginated), lọc theo trạng thái, chia trang; tên lấy từ hồ sơ ứng dụng. */
function DidList() {
  const [status, setStatus] = useState("active");
  const [page, setPage] = useState(0);
  const q = useRoster<RosterDid>("dids", status, page);
  return (
    <Section title="Danh tính trên chuỗi"
      description="Mọi DID đã đăng ký trên chuỗi, kể cả DID bị khoá hoặc thu hồi. Muốn khoá hoặc mở một DID, dùng tab con “Kiểm duyệt DID”.">
      <DidRosterTable q={q} status={status} onStatus={(s) => { setStatus(s); setPage(0); }} page={page} onPage={setPage} />
    </Section>
  );
}

function CheckAddressCard() {
  const [address, setAddress] = useState("");
  const [result, setResult] = useState<RoleSnapshot | null>(null);
  const [err, setErr] = useState("");

  const check = useMutation({
    mutationFn: () =>
      api.get<RoleSnapshot>(`/admin/authority/role/${encodeURIComponent(address.trim())}`),
    onSuccess: (d) => { setResult(d); setErr(""); },
    onError: (e) => { setErr((e as Error).message); setResult(null); },
  });

  return (
    <Section title="Tra cứu quyền theo địa chỉ"
      description="Đọc trực tiếp từ sổ đăng ký trên chuỗi, không phụ thuộc vai trò khai trong ứng dụng.">
      <form className="flex flex-col sm:flex-row gap-3 sm:items-end"
        onSubmit={(e) => { e.preventDefault(); check.mutate(); }}>
        <div className="flex-1">
          <Field label="Địa chỉ ví" value={address} onChange={setAddress} mono placeholder="0x…" required />
        </div>
        <button className="btn-secondary sm:w-36" type="submit" disabled={check.isPending}>
          {check.isPending ? "Đang tra…" : "Tra cứu"}
        </button>
      </form>

      <div role="status" aria-live="polite">
        {err && <div className="mt-4"><Alert tone="bad" title="Không tra cứu được">{err}</Alert></div>}

        {result && (
          <div className="sheet p-5 mt-5 space-y-3">
            <Mono value={result.address} truncate={false} />
            <div className="flex flex-wrap gap-2">
              {result.isActiveAdmin
                ? <Badge tone="ok">Quản trị viên đang hoạt động</Badge>
                : <Badge tone="muted">Không phải quản trị viên</Badge>}
              {result.isActiveIssuer
                ? <Badge tone="ok">Đơn vị cấp bằng đang hoạt động</Badge>
                : <Badge tone="muted">Không phải đơn vị cấp bằng</Badge>}
              {result.canDelegate && <Badge tone="info">Được uỷ quyền lại</Badge>}
              {result.appRole && <Badge tone="muted">Vai trò trong ứng dụng: {roleLabel(result.appRole)}</Badge>}
            </div>

            <dl className="grid sm:grid-cols-2 gap-x-6 gap-y-3 pt-1">
              <Row label="Văn bằng đã cấp (còn hiệu lực)">{result.liveCredentials?.issued ?? 0}</Row>
              {result.liveCredentials?.held != null && (
                <Row label="Văn bằng đang giữ (còn hiệu lực)">{result.liveCredentials.held}</Row>
              )}
              {result.role && (
                <>
                  <Row label="Loại được phép cấp">{maskLabel(result.role.vcTypeMask)}</Row>
                  <Row label="Hạn uỷ quyền">
                    {result.role.expiresAt === 0
                      ? "Vĩnh viễn"
                      : new Date(result.role.expiresAt * 1000).toLocaleString("vi-VN")}
                  </Row>
                  <Row label="Người phê duyệt"><Mono value={result.role.approvedBy} /></Row>
                  <Row label="Trạng thái bản ghi"><RoleStatusBadge status={result.role.status} /></Row>
                </>
              )}
            </dl>

            <p className="text-sm text-muted">
              Nguồn dữ liệu: {result.source === "chain" ? "đọc trực tiếp từ chuỗi" : "chỉ mục cơ sở dữ liệu"}
            </p>
          </div>
        )}
      </div>
    </Section>
  );
}

/**
 * Admin khoá / mở / thu hồi DID của một địa chỉ (admin_*_did).
 *
 * Hai hệ quả của hợp đồng cần nói rõ cho người bấm:
 *  - Thu hồi DID thu hồi luôn quyền admin/issuer của địa chỉ đó (M-01) — chủ có
 *    đăng ký DID mới thì cũng chỉ là một danh tính trắng.
 *  - Chủ đã tự khoá thì admin vẫn khoá được (tiếp quản, M-08); khi đó chủ không
 *    tự mở lại được nữa. Ngược lại, DID chủ tự khoá thì admin KHÔNG mở thay được.
 * Admin thường không đụng được DID của root hay admin khác — hợp đồng sẽ từ chối.
 */
function ModerateDidCard() {
  const qc = useQueryClient();
  const tx = useChainTx();
  // Thu hồi DID là vĩnh viễn nên chỉ root làm được (v3: Hội đồng); admin chỉ khoá / mở khoá (suspend_did / reactivate_did).
  // `callerIsRoot` chỉ đúng khi root còn là ví đơn: ký trực tiếp; không thì dẫn sang trang Hội đồng.
  const callerIsRoot = useAuthorityRoot().data?.callerIsRoot ?? false;
  const [address, setAddress] = useState("");
  const [reason, setReason] = useState<number | null>(null);
  const [did, setDid] = useState<ResolvedDid | null>(null);
  const [err, setErr] = useState("");

  const find = useMutation({
    mutationFn: () => api.getAnonymous<ResolvedDid>(`/did/by-address/${encodeURIComponent(address.trim())}`),
    onSuccess: (d) => { setDid(d); setErr(""); tx.reset(); },
    onError: (e) => { setErr((e as Error).message); setDid(null); },
  });

  const FN = { suspended: ENTRY.suspendDid, active: ENTRY.reactivateDid, revoked: ENTRY.revokeDid };
  const OK_TITLE = { suspended: "Đã khoá DID", active: "Đã mở khoá DID", revoked: "Đã thu hồi DID" };
  const [lastStatus, setLastStatus] = useState<keyof typeof FN>("suspended");
  const act = (status: keyof typeof FN) => {
    if (reason === null) return;
    const code = reason;
    setLastStatus(status);
    const target = address.trim();
    if (status === "revoked" && !callerIsRoot) return;
    void tx.runDetailed({
      fn: FN[status], args: [target, code],
      index: async (out) => {
        const r = await api.post(`/admin/dids/${encodeURIComponent(target)}/status`,
          { status, ...reasonBody(code), txHash: out.hash });
        setReason(null);
        find.mutate();
        qc.invalidateQueries({ queryKey: ["admin"] });
        return r;
      },
    });
  };
  const ready = !!did && reason !== null && !tx.busy;

  return (
    <Section title="Kiểm duyệt DID"
      description="Khoá, mở khoá hoặc thu hồi danh tính của một địa chỉ, ký bằng ví quản trị viên.">
      <form className="flex flex-col sm:flex-row gap-3 sm:items-end"
        onSubmit={(e) => { e.preventDefault(); find.mutate(); }}>
        <div className="flex-1">
          <Field label="Địa chỉ ví" value={address} onChange={setAddress} mono placeholder="0x…" required />
        </div>
        <button className="btn-secondary sm:w-36" type="submit" disabled={find.isPending}>
          {find.isPending ? "Đang tra…" : "Tra DID"}
        </button>
      </form>
      {err && <div className="mt-4" role="status" aria-live="polite"><Alert tone="bad" title="Không tìm thấy DID">{err}</Alert></div>}

      {did && (
        <SignSheet tx={tx} className="mt-5">
          <div className="space-y-4">
            <dl className="grid sm:grid-cols-2 gap-x-6 gap-y-3">
              <Row label="DID"><Mono value={did.did} /></Row>
              <Row label="Trạng thái"><DidStatusBadge status={did.status} /></Row>
            </dl>
            <ReasonSelect label="Lý do (bắt buộc, ghi mã lên chuỗi và nhật ký kiểm toán)" value={reason} onChange={setReason} />
            <div className="flex flex-wrap gap-3">
              <button className="btn-secondary" type="button" disabled={!ready || did.status === "revoked"}
                onClick={() => act("suspended")}>Ký và khoá DID</button>
              <button className="btn-primary" type="button" disabled={!ready || did.status !== "suspended"}
                onClick={() => act("active")}>Ký và mở khoá DID</button>
              {callerIsRoot && (
                <button className="btn-danger" type="button" disabled={!ready || did.status === "revoked"}
                  onClick={() => act("revoked")}>Ký và thu hồi DID</button>
              )}
            </div>
            {!callerIsRoot && (
              <CouncilNote>
                Thu hồi DID là vĩnh viễn và thu hồi luôn quyền quản trị viên hoặc đơn vị cấp bằng của địa chỉ này.
              </CouncilNote>
            )}
            <p className="text-sm text-muted max-w-prose">
              Thu hồi đưa địa chỉ về vai trò người học. Văn bằng đã cấp không tự mất hiệu lực; nếu có gian
              lận, xử lý riêng ở tab Văn bằng. DID do chính chủ tự khoá thì quản trị viên không mở
              thay được; quản trị viên khoá đè lên thì chủ không tự mở được nữa.
            </p>
            <TxProgress tx={tx} okTitle={OK_TITLE[lastStatus]} />
          </div>
        </SignSheet>
      )}
    </Section>
  );
}

/**
 * Tạm ngưng một quản trị viên khác (authority::suspend_admin). Hợp đồng cho quản trị viên đang hoạt động hoặc root làm việc này;
 * đích phải đang hoạt động, không phải root, không phải chính mình. Kích hoạt lại và thu hồi quản trị viên chỉ Hội đồng.
 * Danh sách quản trị viên chỉ hội đồng xem được, nên ở đây nhập địa chỉ rồi đọc quyền thật trên chuỗi trước khi ký.
 */
function SuspendAdminCard() {
  const qc = useQueryClient();
  const tx = useChainTx();
  const { wallet } = useWallet();
  const [address, setAddress] = useState("");
  const [reason, setReason] = useState<number | null>(null);
  const [snap, setSnap] = useState<RoleSnapshot | null>(null);
  const [err, setErr] = useState("");

  const find = useMutation({
    mutationFn: (a: string) => api.get<RoleSnapshot>(`/admin/authority/role/${encodeURIComponent(a)}`),
    onSuccess: (d) => { setSnap(d); setErr(""); },
    onError: (e) => { setErr((e as Error).message); setSnap(null); },
  });

  const target = address.trim();
  const isSelf = !!wallet && normAddress(target) === normAddress(wallet.address);
  const canSuspend = !!snap && snap.isActiveAdmin && !snap.isRoot && !isSelf;

  const suspend = () => {
    if (!canSuspend || reason === null) return;
    const code = reason;
    void tx.runDetailed({
      fn: ENTRY.suspendAdmin, args: [target, code],
      index: async (out) => {
        const r = await api.post(`/admin/authority/admins/${encodeURIComponent(target)}/status`,
          { status: "suspended", ...reasonBody(code), txHash: out.hash });
        setReason(null);
        find.mutate(target);
        qc.invalidateQueries({ queryKey: ["admin"] });
        return r;
      },
    });
  };

  return (
    <Section title="Tạm ngưng quản trị viên"
      description="Quản trị viên đang hoạt động tạm ngưng được một quản trị viên khác. Kích hoạt lại và thu hồi quản trị viên do Hội đồng quyết định.">
      <form className="flex flex-col sm:flex-row gap-3 sm:items-end"
        onSubmit={(e) => { e.preventDefault(); tx.reset(); find.mutate(target); }}>
        <div className="flex-1">
          <Field label="Địa chỉ ví quản trị viên" value={address} onChange={setAddress} mono placeholder="0x…" required />
        </div>
        <button className="btn-secondary sm:w-36" type="submit" disabled={find.isPending}>
          {find.isPending ? "Đang tra…" : "Tra quyền"}
        </button>
      </form>
      {err && <div className="mt-4" role="status" aria-live="polite"><Alert tone="bad" title="Không tra cứu được">{err}</Alert></div>}

      {snap && (
        <SignSheet tx={tx} className="mt-5">
          <div className="space-y-4">
            <dl className="grid sm:grid-cols-2 gap-x-6 gap-y-3">
              <Row label="Địa chỉ"><Mono value={snap.address} /></Row>
              <Row label="Quản trị viên">
                {snap.isRoot
                  ? <Badge tone="info">Quản trị gốc</Badge>
                  : snap.isActiveAdmin
                    ? <Badge tone="ok">Đang hoạt động</Badge>
                    : snap.adminStatus ? <RoleStatusBadge status={snap.adminStatus} /> : <Badge tone="muted">Không phải quản trị viên</Badge>}
              </Row>
            </dl>
            {snap.isRoot && <Alert tone="warn">Không tạm ngưng được quản trị gốc.</Alert>}
            {isSelf && <Alert tone="warn">Không tự tạm ngưng chính mình.</Alert>}
            {!snap.isRoot && (snap.isActiveAdmin || !!snap.adminStatus) && (
              <CouncilNote>Muốn kích hoạt lại hoặc thu hồi quản trị viên này.</CouncilNote>
            )}
            <ReasonSelect label="Lý do (bắt buộc, ghi mã lên chuỗi và nhật ký kiểm toán)" value={reason} onChange={setReason} />
            <button className="btn-secondary" type="button" disabled={!canSuspend || reason === null || tx.busy} onClick={suspend}>
              Ký và tạm ngưng quản trị viên
            </button>
            <TxProgress tx={tx} okTitle="Đã tạm ngưng quản trị viên" />
          </div>
        </SignSheet>
      )}
    </Section>
  );
}

function ResolveDidCard() {
  const [did, setDid] = useState("");
  const [result, setResult] = useState<ResolvedDid | null>(null);
  const [err, setErr] = useState("");

  const resolve = useMutation({
    mutationFn: () => api.getAnonymous<ResolvedDid>(`/did/resolve?did=${encodeURIComponent(did.trim())}`),
    onSuccess: (d) => { setResult(d); setErr(""); },
    onError: (e) => { setErr((e as Error).message); setResult(null); },
  });

  return (
    <Section title="Tra cứu tài liệu DID"
      description="Xem bản ghi DID và kiểm tra nội dung có còn khớp bản neo trên chuỗi không.">
      <form className="flex flex-col sm:flex-row gap-3 sm:items-end"
        onSubmit={(e) => { e.preventDefault(); resolve.mutate(); }}>
        <div className="flex-1">
          <Field label="DID" value={did} onChange={setDid} mono required
            placeholder="did:vnu:0x…" />
        </div>
        <button className="btn-secondary sm:w-36" type="submit" disabled={resolve.isPending}>
          {resolve.isPending ? "Đang tra…" : "Tra cứu"}
        </button>
      </form>

      <div role="status" aria-live="polite">
        {err && <div className="mt-4"><Alert tone="bad" title="Không tra cứu được">{err}</Alert></div>}

        {result && (
          <div className="sheet p-5 mt-5">
            <div className="flex flex-wrap items-center gap-4 mb-4">
              <Rosette seed={result.did} size={64} />
              <div className="min-w-0">
                <h3 className="text-base font-semibold">Tài liệu DID</h3>
                <Mono value={result.did} />
              </div>
            </div>
            <dl className="grid sm:grid-cols-2 gap-x-6 gap-y-3">
              <Row label="Trạng thái"><DidStatusBadge status={result.status} /></Row>
              <Row label="Phiên bản">{result.version}</Row>
              <Row label="Mã nội dung tài liệu (CID)"><Mono value={result.documentCid} /></Row>
              <Row label="Toàn vẹn nội dung">
                {result.integrityOk === null
                  ? <Badge tone="muted">Chưa kiểm được</Badge>
                  : result.integrityOk
                    ? <Badge tone="ok">Khớp bản neo</Badge>
                    : <Badge tone="bad">Nội dung đã bị sửa</Badge>}
              </Row>
              <Row label="Nguồn">{result.source === "chain" ? "Chuỗi" : "Chỉ mục cơ sở dữ liệu"}</Row>
            </dl>
            <DidProfileView document={result.document} did={result.did} />
          </div>
        )}
      </div>
    </Section>
  );
}

interface Migration { old_address: string; new_address: string; old_did: string; new_did: string; note: string; created_at: string }

/**
 * P4.2 — holder mất khoá: ghi nhận ví mới thay cho ví cũ SAU KHI đã xác minh danh
 * tính ngoài hệ thống (phòng đào tạo, giấy tờ). Không có giao dịch: đây là hồ sơ
 * hành chính, không phải quyền — mối nối hai ví là thông tin cá nhân nên chỉ nằm ở
 * CSDL và nhật ký kiểm toán, không lên chuỗi.
 *
 * Trình tự: khoá/thu hồi DID cũ (thẻ "Kiểm duyệt DID") → người dùng lập ví mới và
 * đăng ký DID → ghi nhận ở đây → đơn vị cấp bằng thấy ví mới ở bảng "Cấp lại".
 */
function MigrationCard() {
  const [oldAddress, setOld] = useState("");
  const [newAddress, setNew] = useState("");
  const [note, setNote] = useState("");
  const save = useMutation({
    mutationFn: () => api.post<Migration>("/admin/identity-migrations", {
      oldAddress: oldAddress.trim(), newAddress: newAddress.trim(), note: note.trim(),
    }),
  });
  const ok = (a: string) => /^0x[0-9a-fA-F]{64}$/.test(a.trim());
  return (
    <Card title="Ghi nhận chuyển ví (người học mất khoá)"
      subtitle="Chỉ làm sau khi đã khoá hoặc thu hồi DID của ví cũ và xác minh danh tính người học.">
      <form className="grid sm:grid-cols-2 gap-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <Field label="Ví cũ" value={oldAddress} onChange={setOld} mono required placeholder="0x…"
          hint="DID của ví này phải đã bị khoá hoặc thu hồi." />
        <Field label="Ví mới" value={newAddress} onChange={setNew} mono required placeholder="0x…"
          hint="Ví mới phải đã đăng ký DID." />
        <div className="sm:col-span-2">
          <Field label="Hồ sơ xác minh (ghi vào nhật ký)" value={note} onChange={setNote} required
            placeholder="Đối chiếu CCCD tại phòng đào tạo ngày …" />
        </div>
        <div className="sm:col-span-2">
          <button className="btn-primary" type="submit"
            disabled={save.isPending || !ok(oldAddress) || !ok(newAddress) || note.trim().length < 2}>
            {save.isPending ? "Đang ghi…" : "Ghi nhận chuyển ví"}
          </button>
        </div>
      </form>
      <div role="status" aria-live="polite">
        {save.error && <div className="mt-4"><Alert tone="bad" title="Không ghi nhận được">{(save.error as Error).message}</Alert></div>}
        {save.data && (
          <div className="mt-4"><Alert tone="ok" title="Đã ghi nhận">
            Ví cũ <Mono value={save.data.old_did} /> chuyển sang ví mới <Mono value={save.data.new_did} />.
            Đơn vị cấp bằng giờ thấy ví mới khi bấm "Cấp lại" trên văn bằng của ví cũ.
          </Alert></div>
        )}
      </div>
    </Card>
  );
}
