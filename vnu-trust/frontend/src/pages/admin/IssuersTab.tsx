import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { useWallet } from "../../hooks/useWallet";
import { useAuthorityRoot, useChainTx, runWithReason } from "../../hooks/useChain";
import { ENTRY, bytesArg, hashArg, u64Arg, reasonBody, reasonLabel } from "../../lib/chain";
import ReasonSelect from "../../components/ReasonSelect";
import TrustWindows from "../../components/TrustWindows";
import { buildApprovalVc } from "../../lib/approvalVc";
import { normAddress } from "../../lib/didProfile";
import { VC_TYPES, maskLabel } from "../../lib/constants";
import { Section, Alert, Mono, Field } from "../../components/ui";
import TxProgress, { SignSheet } from "../../components/ChainTx";
import { TabBar, TabPanel, useTabs } from "../../components/Tabs";
import { RoleRosterTable } from "../../components/RosterView";
import { useRoster, type RosterRole, type RosterPage } from "../../lib/roster";
import type { UseQueryResult } from "@tanstack/react-query";

/**
 * Phê duyệt và quản lý đơn vị cấp bằng — hai tab con: danh sách (đọc từ chuỗi, lọc theo trạng thái) và
 * phê duyệt mới.
 *
 * Quy tắc lấy thẳng từ `authority::approve_issuer`:
 *  - root và admin đang hoạt động đều phê duyệt được;
 *  - riêng **bit uỷ quyền** (`VC_TYPE_DELEGATION`) chỉ root mới cấp được;
 *  - địa chỉ được cấp phải có DID còn hoạt động và không đang là admin;
 *  - issuer từng bị thu hồi thì phê duyệt lại được, bản ghi cũ giữ làm vết kiểm toán.
 */
export default function IssuersTab() {
  const sub = useTabs([
    { id: "don-vi", label: "Danh sách đơn vị" },
    { id: "phe-duyet", label: "Phê duyệt mới" },
  ], "muc");
  return (
    <div className="space-y-6">
      <TabBar tabs={sub.visible} active={sub.active} onSelect={sub.select} />
      {sub.active === "don-vi" && <TabPanel id="don-vi"><IssuerList /></TabPanel>}
      {sub.active === "phe-duyet" && <TabPanel id="phe-duyet"><ApproveIssuerCard /></TabPanel>}
    </div>
  );
}

function IssuerList() {
  const [status, setStatus] = useState("active");
  const [page, setPage] = useState(0);
  const q = useRoster<RosterRole>("issuers", status, page);
  return (
    <Section title="Đơn vị cấp bằng"
      description="Mọi đơn vị từng được phê duyệt trên chuỗi, kèm trạng thái thật và lý do mất quyền. Tên lấy từ hồ sơ trong ứng dụng.">
      <IssuerTable q={q} status={status} onStatus={(s) => { setStatus(s); setPage(0); }} page={page} onPage={setPage} />
    </Section>
  );
}

function ApproveIssuerCard() {
  const { wallet } = useWallet();
  const root = useAuthorityRoot();
  const qc = useQueryClient();
  const tx = useChainTx();

  const [address, setAddress] = useState("");
  const [mask, setMask] = useState(1);
  const [expiresAt, setExpiresAt] = useState("");
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  // Giới hạn theo đặc tả chứng thư: tên 1-120, mã tối đa 40 ký tự.
  const nameOk = name.trim().length >= 1 && name.trim().length <= 120;
  const codeOk = code.trim().length <= 40;

  const isRoot = root.data?.callerIsRoot ?? false;
  const expiresUnix = expiresAt ? Math.floor(new Date(expiresAt).getTime() / 1000) : 0;

  const approve = () =>
    void tx.run({
      fn: ENTRY.approveIssuer,
      args: async () => {
        // Chứng thư uỷ quyền luôn được ghim, kể cả khi hợp đồng không bắt buộc.
        // `approve_issuer` đòi CID + hash 32 byte khi có dính uỷ quyền, và chấp
        // nhận hash rỗng khi không (F-01). Ghim trong mọi trường hợp cho một
        // đường mã duy nhất — đổi lại còn có bản ghi kiểm toán của chính lần
        // phê duyệt này, thay vì một trường rỗng không nói lên điều gì.
        if (!wallet) throw new Error("Chưa mở ví.");
        // Chứng thư là VC 2.0 do chính ví này ký; băm neo trên chuỗi là băm của bản đủ proof.
        const { doc, hash } = buildApprovalVc({
          wallet, subjectAddress: address.trim(), subjectDid: `did:vnu:${address.trim()}`,
          vcTypeMask: mask, expiresAt: expiresUnix, name: name.trim(), code: code.trim(),
          approvedAt: new Date().toISOString(),
        });
        const { cid } = await api.post<{ cid: string }>("/ipfs/pin", {
          json: doc,
          name: `delegation-${address.trim().slice(0, 10)}`,
        });
        return [
          address.trim(),
          u64Arg(mask),
          bytesArg(cid),
          hashArg(hash),
          u64Arg(expiresUnix),
        ];
      },
      index: async (out) => {
        const r = await api.post("/admin/authority/issuers", {
          address: address.trim(),
          vcTypeMask: mask,
          expiresAt: expiresUnix,
          txHash: out.hash,
        });
        setAddress("");
        setName("");
        setCode("");
        qc.invalidateQueries({ queryKey: ["admin"] });
        return r;
      },
    });

  return (
    <Section title="Phê duyệt đơn vị cấp bằng"
      description="Ví của bạn ký trực tiếp giao dịch phê duyệt.">
      <div className="mb-4">
        <Alert tone="info" title="Điều kiện phê duyệt">
          Địa chỉ được duyệt phải <strong>đã đăng ký DID và DID còn hoạt động</strong>, và{" "}
          <strong>không đang là quản trị viên</strong>. Quyền “Chứng chỉ uỷ quyền” cho phép đơn vị
          đó cấp quyền tiếp cho đơn vị con, và <strong>chỉ quản trị gốc</strong> giao được quyền này.
        </Alert>
      </div>

      <SignSheet tx={tx}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); approve(); }}>
          <Field label="Địa chỉ ví đơn vị" value={address} onChange={setAddress} mono required
            placeholder="0x…" />

          <Field label="Tên đơn vị" value={name} onChange={setName} required
            hint={name.trim().length > 120 ? "Tên tối đa 120 ký tự." : undefined} />
          <Field label="Mã đơn vị (tuỳ chọn)" value={code} onChange={setCode}
            hint={code.trim().length > 40 ? "Mã tối đa 40 ký tự." : undefined} />

          <fieldset>
            <legend className="label">Loại văn bằng được cấp</legend>
            <ul className="mt-1 space-y-2">
              {VC_TYPES.map((t) => {
                const locked = Boolean(t.rootOnly) && !isRoot;
                return (
                  <li key={t.bit}>
                    <label className={`flex items-center gap-2 min-h-[44px] ${locked ? "text-muted" : ""}`}>
                      <input type="checkbox" disabled={locked} checked={(mask & t.bit) !== 0}
                        onChange={(e) => setMask((m) => (e.target.checked ? m | t.bit : m & ~t.bit))} />
                      {t.label}
                      {t.rootOnly && <span className="text-sm text-muted">(chỉ quản trị gốc)</span>}
                    </label>
                    {locked && (
                      <p className="text-sm text-muted ml-6">
                        Chỉ quản trị gốc mới giao được quyền uỷ quyền lại.
                      </p>
                    )}
                  </li>
                );
              })}
            </ul>
            <p className="text-sm text-muted mt-2">
              Quyền hiện tại: {mask === 0 ? "chưa chọn loại nào" : maskLabel(mask)}
            </p>
          </fieldset>

          <Field label="Hạn uỷ quyền (để trống nếu không hết hạn)" value={expiresAt} onChange={setExpiresAt}
            type="datetime-local"
            hint="Để trống nếu quyền không có ngày hết hạn." />

          <button className="btn-primary" disabled={!address.trim() || !nameOk || !codeOk || mask === 0 || tx.busy}>
            {tx.busy ? tx.label : "Ký và phê duyệt"}
          </button>
        </form>

        <div className="mt-4"><TxProgress tx={tx} okTitle="Đã phê duyệt đơn vị cấp bằng" /></div>
      </SignSheet>
    </Section>
  );
}

type IssuerStatus = "suspended" | "active" | "revoked";

function okTitle(s: IssuerStatus): string {
  if (s === "suspended") return "Đã tạm ngưng đơn vị";
  if (s === "active") return "Đã kích hoạt lại đơn vị";
  return "Đã thu hồi quyền đơn vị";
}

/** Bảng issuer kèm ba thao tác đổi trạng thái, mỗi thao tác là một giao dịch tự ký. */
/** Tên hiển thị của một dòng; đơn vị chưa ghi danh trong ứng dụng thì dùng địa chỉ. */
const nameOf = (r: RosterRole) => (r.registered && r.label ? r.label : r.address);

function IssuerTable({ q, status, onStatus, page, onPage }: {
  q: UseQueryResult<RosterPage<RosterRole>>;
  status: string;
  onStatus: (s: string) => void;
  page: number;
  onPage: (p: number) => void;
}) {
  const qc = useQueryClient();
  const tx = useChainTx();
  const [target, setTarget] = useState<RosterRole | null>(null);
  const [reason, setReason] = useState<number | null>(null);
  const [lastStatus, setLastStatus] = useState<IssuerStatus>("suspended");
  const [renewing, setRenewing] = useState<RosterRole | null>(null);
  const [newExpiry, setNewExpiry] = useState("");
  const [lastWasRenew, setLastWasRenew] = useState(false);
  const title = () => (lastWasRenew ? "Đã gia hạn đơn vị cấp bằng" : okTitle(lastStatus));
  const newExpiryUnix = newExpiry ? Math.floor(new Date(newExpiry).getTime() / 1000) : 0;

  // Gia hạn tại chỗ (authority::renew_issuer): giữ nguyên mặt nạ và trạng thái, chỉ đổi hạn.
  const renew = () => {
    if (!renewing) return;
    const addr = renewing.address;
    setLastWasRenew(true);
    void tx.run({
      fn: ENTRY.renewIssuer,
      args: [addr, u64Arg(newExpiryUnix)],
      index: async (out) => {
        const r = await api.post(
          `/admin/authority/issuers/${encodeURIComponent(addr)}/renew`,
          { expiresAt: newExpiryUnix, txHash: out.hash },
        );
        setRenewing(null); setNewExpiry("");
        qc.invalidateQueries({ queryKey: ["admin"] });
        return r;
      },
    });
  };

  const change = (status: IssuerStatus) => {
    if (!target || reason === null) return;
    const code = reason;
    setLastWasRenew(false);
    setLastStatus(status);
    const fn =
      status === "suspended" ? ENTRY.suspendIssuer
        : status === "active" ? ENTRY.reactivateIssuer
          : ENTRY.revokeIssuer;
    const codedFn =
      status === "suspended" ? ENTRY.suspendIssuerCoded
        : status === "active" ? ENTRY.reactivateIssuerCoded
          : ENTRY.revokeIssuerCoded;
    void runWithReason(tx, {
      coded: { fn: codedFn, args: [target.address, code] },
      legacy: { fn, args: [target.address, bytesArg(reasonLabel(code))] },
      index: async (out, coded) => {
        const r = await api.post(
          `/admin/authority/issuers/${encodeURIComponent(target.address)}/status`,
          { status, ...reasonBody(code, coded), txHash: out.hash },
        );
        setTarget(null); setReason(null);
        qc.invalidateQueries({ queryKey: ["admin"] });
        return r;
      },
    });
  };

  return (
    <>
      <RoleRosterTable kind="issuers" q={q} status={status} onStatus={onStatus} page={page} onPage={onPage}
        emptyHint="Phê duyệt đơn vị ở tab con “Phê duyệt mới”."
        actions={(r) => r.status === "revoked" ? null : (
          <>
            <button type="button" className="btn-secondary"
              aria-label={`Đổi trạng thái của ${nameOf(r)}`}
              onClick={() => { setTarget(r); setReason(null); setRenewing(null); tx.reset(); }}>
              Đổi trạng thái
            </button>{" "}
            <button type="button" className="btn-secondary"
              aria-label={`Gia hạn của ${nameOf(r)}`}
              onClick={() => { setRenewing(r); setNewExpiry(""); setTarget(null); tx.reset(); }}>
              Gia hạn
            </button>
          </>
        )} />

      {renewing ? (
        <div className="mt-5">
          <SignSheet tx={tx}>
            <div className="space-y-4">
              <div>
                <p>Gia hạn của <strong>{nameOf(renewing)}</strong></p>
                <Mono value={renewing.address} />
              </div>
              <Field label="Hạn mới (giờ địa phương)" value={newExpiry} onChange={setNewExpiry}
                type="datetime-local"
                hint="Phải sau hạn hiện tại; mặt nạ loại văn bằng và trạng thái giữ nguyên." />
              <div className="flex flex-wrap gap-3">
                <button className="btn-primary" type="button"
                  disabled={newExpiryUnix <= 0 || tx.busy}
                  onClick={renew}>Ký và gia hạn</button>
                <button className="btn-quiet" type="button"
                  onClick={() => { setRenewing(null); setNewExpiry(""); }}>Đóng</button>
              </div>
            </div>
            <div className="mt-4"><TxProgress tx={tx} okTitle={title()} /></div>
          </SignSheet>
        </div>
      ) : target ? (
        <div className="mt-5">
          <SignSheet tx={tx}>
            <div className="space-y-4">
              <div>
                <p>Đổi trạng thái của <strong>{nameOf(target)}</strong></p>
                <Mono value={target.address} />
              </div>
              <ReasonSelect label="Lý do (ghi mã lên chuỗi và vào nhật ký kiểm toán)" value={reason} onChange={setReason} />
              <div className="flex flex-wrap gap-3">
                <button className="btn-secondary" type="button"
                  disabled={reason === null || tx.busy}
                  onClick={() => change("suspended")}>Ký và tạm ngưng</button>
                <button className="btn-primary" type="button"
                  disabled={reason === null || tx.busy}
                  onClick={() => change("active")}>Ký và kích hoạt lại</button>
                <button className="btn-danger" type="button"
                  disabled={reason === null || tx.busy}
                  onClick={() => change("revoked")}>Ký và thu hồi quyền</button>
                <button className="btn-quiet" type="button"
                  onClick={() => { setTarget(null); setReason(null); }}>Đóng</button>
              </div>
              <p className="text-sm text-muted">
                Thu hồi là vĩnh viễn với bản ghi hiện tại, nhưng địa chỉ vẫn được phê duyệt lại sau
                này. Bản ghi cũ ở lại trên chuỗi làm vết kiểm toán.
              </p>
            </div>
            <div className="mt-4"><TxProgress tx={tx} okTitle={title()} /></div>
          </SignSheet>
          <TrustWindows issuer={target.address} label={nameOf(target)}
            knownName={(a) => q.data?.items.find((r) => r.registered && r.label && normAddress(r.address) === a)?.label} />
        </div>
      ) : (
        <div className="mt-4"><TxProgress tx={tx} okTitle={title()} /></div>
      )}
    </>
  );
}
