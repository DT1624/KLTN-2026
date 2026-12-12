import { useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type BatchCheckResponse, type BatchPage, type Credential } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useChainTx, useMe, useChainMode, runWithReason } from "../hooks/useChain";
import { useTitle } from "../hooks/useTitle";
import { buildApprovalVc } from "../lib/approvalVc";
import { vcIdHash } from "../lib/vcid";
import { leafOf, buildTree } from "../lib/merkle";
import { ENTRY, VIEW, view, bytesArg, hashArg, u64Arg, reasonBody, reasonLabel, explorerTxUrl, chainConfigured } from "../lib/chain";
import { pickFreeIndices, retryOnIndexUsed, MAX_INDEX_RETRY } from "../lib/statusPick";
import { chainViews } from "../lib/verify";
import { ISSUABLE_VC_TYPES, VC_TYPE_DELEGATION, issuableTypesFor, maskLabel } from "../lib/constants";
import { readRoleRecord } from "../lib/didProfile";
import {
  buildCredential, emptyRecipient, recipientProblem, recipientFromSubject, vcKindOf,
  type RecipientForm, type VcKind,
} from "../lib/vcBuild";
import { Section, StatusBadge, RoleStatusBadge, Alert, Spinner, Empty, Mono, Ledger, Field, Badge, Row } from "../components/ui";
import { TabBar, TabPanel, useTabs } from "../components/Tabs";
import TxProgress, { SignSheet } from "../components/ChainTx";
import Pager from "../components/Pager";
import { PAGE_SIZE } from "../lib/pageSize";
import ReviewPanel from "../components/ReviewPanel";
import ReasonSelect from "../components/ReasonSelect";
import { ProfileUpdateBanner } from "../components/DidProfileView";
import { openRecord, sealCredential } from "../lib/vcStore";
import { openVault, type VaultBackupFile, type VaultRecord } from "../lib/vault";
import { recoverIssued } from "../lib/recoverIssued";
import { disclosedSubject } from "../lib/selectiveDisclosure";
import BatchTable from "../components/BatchTable";
import RootHoldNote from "../components/RootHoldNote";
import SignedStatusLists from "../components/SignedStatusLists";
import type { VcEnvelope } from "../lib/vcCrypto";
import { MonthlyBars, BarList, type MonthPoint } from "../components/charts";
import {
  postIndexWithPending, listPending, retryPending, removePending, bodyBytes, MAX_BODY_BYTES, type PendingIndex,
} from "../lib/pendingIndex";

/**
 * Cất bản của đơn vị cấp vào két trên thiết bị (GĐ1). Lỗi két KHÔNG làm hỏng việc cấp:
 * trả về câu cảnh báo (hoặc null nếu cất đủ). Mỗi mục được két tự kiểm trước khi ghi.
 */
async function vaultIssued(
  wallet: NonNullable<ReturnType<typeof useWallet>["wallet"]>,
  vcType: number, root: string, anchorTxHash: string, items: Record<string, unknown>[],
  holders: { holderDid: string; holderAddress: string }[],
): Promise<string | null> {
  try {
    const vault = openVault(wallet);
    const failed: string[] = [];
    for (let i = 0; i < items.length; i++) {
      const it = items[i]!;
      try {
        // GĐ4: máy chủ không còn biết người nhận; két của đơn vị cấp là nơi DUY NHẤT ghi nhớ điều đó.
        await vault.put("issuer", it.vcId as string, it.envelope as VcEnvelope, {
          issuerAddress: wallet.address, issuerDid: wallet.did,
          holderDid: holders[i]!.holderDid, holderAddress: holders[i]!.holderAddress,
          vcType, issuedAt: it.issuedAt as string, expiresAt: (it.expiresAt as string | null) ?? null,
          statusIndex: it.statusIndex as number, merkleRoot: root, merkleProof: it.merkleProof as string[],
          contentHash: it.contentHash as string, proofValue: it.proofValue as string, anchorTxHash,
        });
      } catch {
        failed.push(it.vcId as string);
      }
    }
    window.dispatchEvent(new Event("vnu-vault"));
    return failed.length
      ? `Chưa cất được ${failed.length}/${items.length} văn bằng vào két trên thiết bị. Việc cấp vẫn thành công.`
      : null;
  } catch (e) {
    return `Thiết bị không cho lưu két (${(e as Error).message}). Việc cấp vẫn thành công.`;
  }
}

interface Stats {
  active: number; suspended: number; expired: number; revoked: number; total: number;
  byMonth: MonthPoint[];
  byType: { vcType: number; label: string; count: number }[];
  /** Văn bằng còn phong bì chưa được người học nhận (dịch vụ cũ không có trường này). */
  unclaimed?: number;
  /** Giây Unix hạn uỷ quyền của chính đơn vị; 0 = không hạn; null/thiếu = không đọc được. */
  roleExpiresAt?: number | null;
}

/** Cụm số liệu của đơn vị cấp, đặt ngay trên danh sách văn bằng đã cấp. */
function IssuerStatsBlock({ stats }: { stats: Stats }) {
  const exp = stats.roleExpiresAt;
  const daysLeft = typeof exp === "number" && exp > 0 ? (exp * 1000 - Date.now()) / 86_400_000 : null;
  const expDate = typeof exp === "number" && exp > 0 ? new Date(exp * 1000).toLocaleDateString("vi-VN") : "";
  return (
    <div className="space-y-4">
      <Ledger items={[
        { label: "Còn hiệu lực", value: stats.active },
        { label: "Tạm ngưng", value: stats.suspended },
        { label: "Hết hạn", value: stats.expired },
        { label: "Đã thu hồi", value: stats.revoked },
        { label: "Tổng đã cấp", value: stats.total },
      ]} />
      {(stats.unclaimed ?? 0) > 0 && (
        <p className="text-sm text-ink-2">Người học chưa nhận: {stats.unclaimed!.toLocaleString("vi-VN")}</p>
      )}
      {daysLeft !== null && daysLeft <= 30 && (
        <Alert tone="warn" title={`Uỷ quyền cấp bằng của bạn ${daysLeft <= 0 ? "đã hết hạn" : "hết hạn"} ngày ${expDate}`}>
          Liên hệ quản trị viên để gia hạn trước khi uỷ quyền hết hiệu lực.
        </Alert>
      )}
      {daysLeft !== null && daysLeft > 30 && <p className="text-sm text-ink-2">Uỷ quyền cấp bằng có hiệu lực đến ngày {expDate}.</p>}
      {exp === 0 && <p className="text-sm text-ink-2">Uỷ quyền cấp bằng: không thời hạn.</p>}
      {stats.total > 0 && (
        <div className="grid lg:grid-cols-2 gap-4">
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold mb-3">Văn bằng cấp theo tháng</h3>
            <MonthlyBars data={stats.byMonth} />
          </div>
          <div className="sheet p-5 min-w-0">
            <h3 className="text-base font-semibold mb-3">Theo loại văn bằng</h3>
            <BarList items={stats.byType.map((t) => ({ key: String(t.vcType), label: t.label, count: t.count }))} />
          </div>
        </div>
      )}
      <p className="text-sm text-muted">Số liệu theo chỉ mục dịch vụ; trạng thái từng văn bằng trong danh sách đọc từ chuỗi; chưa gồm trạng thái tạm giữ cả lô.</p>
    </div>
  );
}

/**
 * Khu vực của đơn vị cấp bằng.
 *
 * Toàn bộ vòng cấp văn bằng chạy trong trình duyệt (gói v2): xin chỉ số trạng thái →
 * dựng và ký từng văn bằng → mã hoá phong bì → dựng cây Merkle → ví ký `anchor_batch`
 * (MỘT giao dịch cho cả lô, chuỗi chỉ giữ gốc) → chờ chuỗi xác nhận → gửi lô cho backend
 * ghi chỉ mục. Không còn ô "Mã giao dịch".
 */
export default function Issuer() {
  useTitle("Cấp văn bằng");
  const me = useMe();
  const stats = useQuery({ queryKey: ["issuer", "stats"], queryFn: () => api.get<Stats>("/issuer/stats") });

  const { active, select, visible } = useTabs([
    { id: "cap", label: "Cấp văn bằng mới" },
    { id: "da-cap", label: "Văn bằng đã cấp", count: stats.data?.total },
    // Chỉ issuer có bit uỷ quyền (do root cấp) mới cấp được sub-issuer.
    { id: "uy-quyen", label: "Uỷ quyền", hidden: !me.data?.onChain.canDelegate },
  ]);

  const on = me.data?.onChain;

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">Cấp văn bằng</h1>
        <p className="text-muted mt-2 max-w-prose">Mỗi lô văn bằng bạn cấp được neo lên chuỗi bằng một gốc Merkle duy nhất.</p>
      </header>

      {on && !on.hasActiveDid && (
        <Alert tone="warn" title="Ví này chưa đăng ký DID">
          Sổ đăng ký trên chuỗi kiểm tra DID của <strong>cả</strong> đơn vị cấp lẫn người nhận trước khi cho cấp
          văn bằng. Sang <Link className="link" to="/account">trang Tài khoản</Link> để
          đăng ký trước.
        </Alert>
      )}
      {on && on.hasActiveDid && !on.isActiveIssuer && (
        <Alert tone="bad" title="Ví này chưa có quyền cấp bằng trên chuỗi">
          Ví này chưa được quản trị viên phê duyệt làm đơn vị cấp bằng trên chuỗi. Chưa có quyền thì giao dịch
          cấp văn bằng sẽ bị sổ đăng ký từ chối.
        </Alert>
      )}

      <ProfileUpdateBanner />

      <PendingIndexPanel />

      <TabBar tabs={visible} active={active} onSelect={select} />

      {active === "cap" && (
        <TabPanel id="cap">
          <IssueCard />
        </TabPanel>
      )}
      {active === "da-cap" && (
        <TabPanel id="da-cap">
          <div className="space-y-6">
            {stats.data && <IssuerStatsBlock stats={stats.data} />}
            <IssuedList onNew={() => select("cap")} />
            <SignedStatusLists />
          </div>
        </TabPanel>
      )}
      {active === "uy-quyen" && <TabPanel id="uy-quyen"><DelegationPanel /></TabPanel>}
    </div>
  );
}

interface Delegation {
  canDelegate: boolean;
  delegableMask: number;
  expiresAt: number;
  subIssuers: { address: string; label: string | null; vcTypeMask: number; expiresAt: number; status: string }[];
  source: string;
}

/**
 * Cấp và quản lý sub-issuer qua uỷ quyền (approve_issuer do chính issuer ký).
 *
 * Luật do hợp đồng quyết định, giao diện chỉ dựng sẵn cho đúng:
 *  - loại văn bằng của sub-issuer phải nằm trong phạm vi của mình, không có bit uỷ quyền;
 *  - hạn không vượt hạn của mình (mình có hạn thì sub-issuer bắt buộc có hạn);
 *  - chỉ cấp được cho địa chỉ chưa từng là issuer;
 *  - kèm chứng thư uỷ quyền (CID + hash) — ghim lên IPFS trước khi ký.
 * Sub-issuer mất quyền ngay khi quyền của mình bị tạm ngưng, thu hồi hay hết hạn (M-02).
 */
function DelegationPanel() {
  const qc = useQueryClient();
  const tx = useChainTx();
  const { wallet } = useWallet();
  const info = useQuery({ queryKey: ["issuer", "delegation"], queryFn: () => api.get<Delegation>("/issuer/delegation") });
  const [address, setAddress] = useState("");
  const [mask, setMask] = useState(0);
  const [expiresAt, setExpiresAt] = useState("");
  const [reason, setReason] = useState<number | null>(null);
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  // Giới hạn theo đặc tả chứng thư: tên 1-120, mã tối đa 40 ký tự.
  const nameOk = name.trim().length >= 1 && name.trim().length <= 120;
  const codeOk = code.trim().length <= 40;
  // Thao tác gần nhất, để thông báo đúng động từ và hiện tiến trình ở đúng khung.
  const [lastAct, setLastAct] = useState<"approve" | "suspended" | "revoked" | null>(null);
  const [subPage, setSubPage] = useState(0);

  if (info.isLoading) return <Spinner />;
  if (!info.data) return <Alert tone="bad" title="Không đọc được quyền uỷ quyền">{String(info.error ?? "")}</Alert>;
  const d = info.data;
  const subPages = Math.max(1, Math.ceil(d.subIssuers.length / PAGE_SIZE));
  const curSubPage = Math.min(subPage, subPages - 1);
  const myExpiry = d.expiresAt;
  const expiresUnix = expiresAt ? Math.floor(new Date(expiresAt).getTime() / 1000) : 0;
  const expiryOk = myExpiry === 0 || (expiresUnix !== 0 && expiresUnix <= myExpiry);
  const types = ISSUABLE_VC_TYPES.filter((t) => (d.delegableMask & t.bit) !== 0);

  const approve = () => {
    setLastAct("approve");
    void tx.run({
      fn: ENTRY.approveIssuer,
      args: async () => {
        if (!wallet) throw new Error("Chưa mở ví.");
        // Chứng thư là VC 2.0 do chính ví này ký; băm neo trên chuỗi là băm của bản đủ proof.
        const { doc, hash } = buildApprovalVc({
          wallet, subjectAddress: address.trim(), subjectDid: `did:vnu:${address.trim()}`,
          vcTypeMask: mask, expiresAt: expiresUnix, name: name.trim(), code: code.trim(),
          approvedAt: new Date().toISOString(),
        });
        const { cid } = await api.post<{ cid: string }>("/ipfs/pin", { json: doc, name: `delegation-${address.trim().slice(0, 10)}` });
        return [address.trim(), u64Arg(mask), bytesArg(cid), hashArg(hash), u64Arg(expiresUnix)];
      },
      index: async (out) => {
        const r = await api.post("/issuer/sub-issuers", { address: address.trim(), vcTypeMask: mask, expiresAt: expiresUnix, txHash: out.hash });
        setAddress(""); setMask(0); setExpiresAt(""); setName(""); setCode("");
        qc.invalidateQueries({ queryKey: ["issuer", "delegation"] });
        return r;
      },
    });
  };

  const setStatus = (target: string, status: "suspended" | "revoked") => {
    if (reason === null) return;
    const rc = reason;
    setLastAct(status);
    void runWithReason(tx, {
      coded: { fn: status === "suspended" ? ENTRY.suspendIssuerCoded : ENTRY.revokeIssuerCoded, args: [target, rc] },
      legacy: { fn: status === "suspended" ? ENTRY.suspendIssuer : ENTRY.revokeIssuer, args: [target, bytesArg(reasonLabel(rc))] },
      index: async (out, coded) => {
        const r = await api.post(`/issuer/sub-issuers/${encodeURIComponent(target)}/status`, { status, ...reasonBody(rc, coded), txHash: out.hash });
        setReason(null);
        qc.invalidateQueries({ queryKey: ["issuer", "delegation"] });
        return r;
      },
    });
  };

  const statusPhase = lastAct === "suspended" || lastAct === "revoked";

  return (
    <div className="space-y-6">
      <SignSheet tx={tx} phase={statusPhase ? "draft" : undefined}>
        <h2 className="text-lg font-semibold">Uỷ quyền cho đơn vị khác</h2>
        <dl className="mt-3 space-y-1">
          <Row label="Phạm vi được giao">{maskLabel(d.delegableMask)}</Row>
          <Row label="Hạn của bạn">{myExpiry === 0 ? "Vĩnh viễn" : new Date(myExpiry * 1000).toLocaleString("vi-VN")}</Row>
        </dl>
        <div className="mt-5 grid md:grid-cols-2 gap-4">
          <Field label="Địa chỉ ví đơn vị được uỷ quyền (đã đăng ký DID, chưa từng là đơn vị cấp bằng)" value={address} onChange={setAddress} mono placeholder="0x…" />
          <Field label={myExpiry === 0 ? "Hạn (để trống = vĩnh viễn)" : "Hạn (bắt buộc, không vượt hạn của bạn)"} value={expiresAt} type="datetime-local" onChange={setExpiresAt} />
          <Field label="Tên đơn vị" value={name} onChange={setName} required
            hint={name.trim().length > 120 ? "Tên tối đa 120 ký tự." : undefined} />
          <Field label="Mã đơn vị (tuỳ chọn)" value={code} onChange={setCode}
            hint={code.trim().length > 40 ? "Mã tối đa 40 ký tự." : undefined} />
        </div>
        <fieldset className="mt-4 min-w-0">
          <legend className="label mb-2">Loại văn bằng được giao</legend>
          <div className="flex flex-wrap gap-4">
            {types.map((t) => (
              <label key={t.bit} className="flex items-center gap-2">
                <input type="checkbox" className="w-5 h-5" checked={(mask & t.bit) !== 0} onChange={(e) => setMask(e.target.checked ? mask | t.bit : mask & ~t.bit)} />
                {t.label}
              </label>
            ))}
          </div>
        </fieldset>
        {!expiryOk && <div className="mt-3"><Alert tone="warn" title="Hạn không hợp lệ">Đơn vị được uỷ quyền không được có hạn dài hơn hạn uỷ quyền của bạn.</Alert></div>}
        <div className="mt-5 space-y-4">
          <button className="btn-primary" type="button"
            disabled={tx.busy || mask === 0 || address.trim().length < 3 || !nameOk || !codeOk || !expiryOk} onClick={approve}>
            Ký và uỷ quyền
          </button>
          {!statusPhase && <TxProgress tx={tx} okTitle="Đã uỷ quyền" />}
        </div>
      </SignSheet>

      <Section title="Đơn vị được uỷ quyền do bạn cấp" description="Bạn tạm ngưng hoặc thu hồi được; kích hoạt lại thì nhờ quản trị viên.">
        {d.subIssuers.length === 0 ? <Empty title="Chưa uỷ quyền cho đơn vị nào" /> : (
          <div className="space-y-4">
            <SignSheet tx={tx} phase={statusPhase ? undefined : "draft"}>
              <ReasonSelect label="Lý do (bắt buộc khi tạm ngưng hoặc thu hồi uỷ quyền)" value={reason} onChange={setReason} />
              {statusPhase && (
                <div className="mt-4">
                  <TxProgress tx={tx} okTitle={lastAct === "suspended" ? "Đã tạm ngưng uỷ quyền" : "Đã thu hồi uỷ quyền"} />
                </div>
              )}
            </SignSheet>
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>Địa chỉ</th><th>Phạm vi</th><th>Hạn</th><th>Trạng thái</th><th></th></tr></thead>
                <tbody>
                  {d.subIssuers.slice(curSubPage * PAGE_SIZE, (curSubPage + 1) * PAGE_SIZE).map((s) => (
                    <tr key={s.address}>
                      <td><Mono value={s.address} />{s.label && <div className="text-sm text-muted">{s.label}</div>}</td>
                      <td>{maskLabel(s.vcTypeMask)}</td>
                      <td>{s.expiresAt === 0 ? "Vĩnh viễn" : new Date(s.expiresAt * 1000).toLocaleDateString("vi-VN")}</td>
                      <td><RoleStatusBadge status={s.status} /></td>
                      <td className="text-right whitespace-nowrap space-x-2">
                        <button className="btn-secondary" type="button" disabled={tx.busy || reason === null || s.status !== "active"}
                          onClick={() => setStatus(s.address, "suspended")}>Tạm ngưng uỷ quyền</button>
                        <button className="btn-danger" type="button" disabled={tx.busy || reason === null || s.status === "revoked"}
                          onClick={() => setStatus(s.address, "revoked")}>Thu hồi uỷ quyền</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={curSubPage} pages={subPages} hasNext={curSubPage < subPages - 1} onPage={setSubPage} />
          </div>
        )}
      </Section>
      {d.subIssuers.length > 0 && <ReviewPanel mode="parent" issuers={d.subIssuers} />}
    </div>
  );
}

/** Số văn bằng tối đa một lô — khớp MAX_BATCH_ITEMS của hợp đồng và hai backend. */
const MAX_BATCH_ITEMS = 256;

const NO_CHAIN_CHECK = "Không kiểm được DID người nhận trên chuỗi";
const normAddr = (a: string) => "0x" + a.trim().replace(/^0x/i, "").toLowerCase().padStart(64, "0");
const utf8OfHex = (h: string) =>
  new TextDecoder().decode(Uint8Array.from((h.replace(/^0x/i, "").match(/../g) ?? []).map((x) => parseInt(x, 16))));

/**
 * M-1 / A2 chuyển từ máy chủ sang trình duyệt đơn vị cấp (GĐ4): máy chủ không còn biết người nhận,
 * nên TRƯỚC khi niêm phong, trình duyệt kiểm với chuỗi rằng DID khai cho người nhận đúng là DID
 * đang hoạt động của ví đó. Trả thông điệp lỗi hoặc `null` nếu ổn.
 *
 * - Luôn kiểm: DID kết thúc bằng địa chỉ ví đã khai.
 * - `live` (VERIFY_ONCHAIN bật): `getDidByOwner(ví) == holderDid` và `hasActiveDid(ví) == true`;
 *   chuỗi không trả lời ⇒ CHẶN (không bao giờ coi là đạt).
 * - Không `live` (VERIFY_ONCHAIN=false, không có chuỗi để hỏi): chỉ kiểm định dạng và danh bạ
 *   (/entities/by-address, do sealCredential làm khi niêm phong). Đây là chế độ diễn tập, không phải bảo đảm.
 */
async function recipientChainProblem(r: { holderAddress: string; holderDid: string }, live: boolean): Promise<string | null> {
  const addr = r.holderAddress.trim();
  const did = r.holderDid.trim();
  if (!did.includes(":") || normAddr(did.slice(did.lastIndexOf(":") + 1)) !== normAddr(addr)) {
    return "DID người nhận phải kết thúc bằng địa chỉ ví người nhận";
  }
  if (!live) return null;
  const active = await chainViews().hasActiveDid(addr);
  if (active === null) return NO_CHAIN_CHECK;
  if (!active) return "Người nhận chưa có DID đang hoạt động trên chuỗi";
  let onChainDid: string;
  try {
    const rec = await view<[{ did_string?: string }]>(VIEW.getDidByOwner, [addr]);
    if (typeof rec?.[0]?.did_string !== "string") return NO_CHAIN_CHECK;
    onChainDid = utf8OfHex(rec[0].did_string);
  } catch {
    return NO_CHAIN_CHECK;
  }
  if (onChainDid !== did) return "DID khai cho người nhận không khớp DID đã đăng ký cho ví này trên chuỗi";
  return null;
}

/**
 * Kiểm cục bộ những điều backend sẽ từ chối SAU khi chuỗi đã nhận giao dịch (H-1):
 * tự cấp cho chính mình, người nhận trùng trong lô, thân yêu cầu quá lớn (máy chủ giới hạn 2 MB).
 * Trả thông điệp lỗi hoặc `null` nếu ổn.
 */
function localIndexProblem(selfAddress: string, holderAddresses: string[], body: unknown): string | null {
  const self = selfAddress.trim().toLowerCase();
  const seen = new Set<string>();
  for (let i = 0; i < holderAddresses.length; i++) {
    const a = holderAddresses[i]!.trim().toLowerCase();
    const where = holderAddresses.length > 1 ? `Dòng ${i + 1}: ` : "";
    if (a === self) return `${where}người nhận không được là chính ví đang ký — đơn vị cấp không tự cấp văn bằng cho mình`;
    if (seen.has(a)) return `${where}người nhận trùng với một dòng khác trong lô`;
    seen.add(a);
  }
  if (bodyBytes(body) >= MAX_BODY_BYTES) {
    return "Lô quá lớn để gửi một lần (gần giới hạn 2 MB của máy chủ) — hãy chia thành nhiều lô nhỏ hơn";
  }
  return null;
}

/** Danh sách "đã lên chuỗi nhưng chưa ghi chỉ mục" của ví đang mở; cho gửi lại đúng thân đã lưu. */
function PendingIndexPanel() {
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errs, setErrs] = useState<Record<string, string>>({});
  const list = useQuery({
    queryKey: ["issuer", "pending-index", wallet?.address],
    queryFn: () => listPending(wallet!.address),
    enabled: !!wallet,
  });
  if (!list.data?.length) return null;

  const retry = async (p: PendingIndex) => {
    setBusyId(p.id);
    try {
      await retryPending(p);
      setErrs((e) => { const n = { ...e }; delete n[p.id]; return n; });
    } catch (e) {
      setErrs((x) => ({ ...x, [p.id]: (e as Error).message }));
    } finally {
      setBusyId(null);
      qc.invalidateQueries({ queryKey: ["issuer"] });
    }
  };
  const discard = async (p: PendingIndex) => {
    const ok = window.confirm(
      "Bỏ bản ghi chờ này? Giao dịch đã nằm trên chuỗi và KHÔNG thu hồi được. Nếu bỏ, máy chủ sẽ không có chỉ mục cho " +
      "các văn bằng của lô này (người nhận không thấy văn bằng), và dữ liệu mã hoá đã lưu trên máy này sẽ mất.",
    );
    if (!ok) return;
    await removePending(p.id);
    qc.invalidateQueries({ queryKey: ["issuer", "pending-index"] });
  };

  return (
    <Alert tone="bad" title="Giao dịch đã lên chuỗi nhưng chưa ghi được chỉ mục">
      <p>
        Các lô dưới đây đã được chuỗi xác nhận nhưng máy chủ chưa ghi chỉ mục. Dữ liệu được giữ trên máy này;
        bấm "Ghi lại chỉ mục" để gửi lại đúng nội dung đã ký.
      </p>
      <ul className="mt-3 space-y-3">
        {list.data.map((p) => (
          <li key={p.id} className="border border-rule rounded-sheet p-3">
            <div className="font-semibold">{p.label}</div>
            <div className="text-sm text-muted">Lưu lúc {new Date(p.createdAt).toLocaleString("vi-VN")}</div>
            {errs[p.id] && <p className="text-sm mt-1">Lần gửi lại thất bại: {errs[p.id]}</p>}
            <div className="mt-2 flex flex-wrap gap-3">
              <button type="button" className="btn-primary" disabled={busyId !== null} onClick={() => void retry(p)}>
                {busyId === p.id ? "Đang gửi…" : "Ghi lại chỉ mục"}
              </button>
              <button type="button" className="btn-quiet" disabled={busyId !== null} onClick={() => void discard(p)}>
                Bỏ bản ghi này
              </button>
            </div>
          </li>
        ))}
      </ul>
    </Alert>
  );
}

/** Mã hoá phong bì tuần tự theo khối nhỏ: mỗi văn bằng cần một lần tra khoá công khai của người nhận. */
async function mapChunked<T, R>(items: T[], size: number, fn: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(...(await Promise.all(items.slice(i, i + size).map(fn))));
  }
  return out;
}

/**
 * Lấy `count` chỉ số trạng thái chưa dùng; trả về TĂNG DẦN để gán theo thứ tự dòng.
 * Có chuỗi (live) thì tự chọn từ dải bit trên chuỗi để máy chủ không biết trước cỡ lô;
 * lỗi đọc chuỗi hoặc không ở chế độ live thì dự phòng hỏi máy chủ như cũ.
 */
async function takeFreeIndices(count: number, o: { address: string; live: boolean; exclude: Set<number> }): Promise<number[]> {
  if (o.live && chainConfigured()) {
    try {
      return await pickFreeIndices(count, { address: o.address, exclude: o.exclude });
    } catch (e) {
      console.warn("Không tự chọn được chỉ số trạng thái từ chuỗi, dùng gợi ý của máy chủ:", e);
    }
  }
  const r = await api.get<{ indices: number[] }>(`/issuer/status-list/free?count=${count}`);
  const idx = [...r.indices].sort((a, b) => a - b);
  if (idx.length < count) throw new Error("Danh sách trạng thái của đơn vị không còn đủ chỗ trống cho lô này");
  return idx.slice(0, count);
}

/** Trường nhập của một dòng người nhận, theo loại văn bằng. */
function RecipientFields({ kind, row, onChange, hintAddress }: {
  kind: VcKind; row: RecipientForm; onChange: (k: keyof RecipientForm, v: string) => void; hintAddress?: string;
}) {
  const coursesId = useId();
  const f = (k: keyof RecipientForm, label: string, extra?: { placeholder?: string; type?: string; mono?: boolean; hint?: string }) => (
    <Field label={label} value={row[k]} required onChange={(v) => onChange(k, v)} {...extra} />
  );
  return (
    <div className="grid md:grid-cols-2 gap-4">
      <Field label="Địa chỉ ví người nhận" value={row.holderAddress} mono required placeholder="0x…"
        onChange={(v) => onChange("holderAddress", v)}
        hint={hintAddress ?? "Người nhận phải đã đăng ký DID, nếu chưa thì sổ đăng ký từ chối."} />
      <Field label="DID người nhận" value={row.holderDid} mono required placeholder="did:vnu:0x…"
        onChange={(v) => onChange("holderDid", v)} />
      {f("fullName", "Họ và tên")}
      {kind === "degree" && (
        <>
          {f("dateOfBirth", "Ngày sinh", { type: "date" })}
          {f("studentId", "Mã sinh viên", { placeholder: "21020123" })}
          {f("major", "Ngành", { placeholder: "Công nghệ thông tin" })}
          {f("faculty", "Khoa hoặc trường", { placeholder: "Trường Đại học Công nghệ" })}
          {f("year", "Năm tốt nghiệp", { placeholder: String(new Date().getFullYear()) })}
          {f("classification", "Xếp loại", { placeholder: "Giỏi" })}
        </>
      )}
      {kind === "transcript" && (
        <>
          {f("studentId", "Mã sinh viên", { placeholder: "21020123" })}
          {f("gpa", "Điểm trung bình (GPA)", { placeholder: "3.42" })}
          {f("totalCredits", "Tổng số tín chỉ", { placeholder: "136" })}
          <div className="md:col-span-2">
            <label className="label" htmlFor={coursesId}>
              Học phần (tuỳ chọn, mỗi dòng: tên học phần; tín chỉ; điểm)
            </label>
            <textarea id={coursesId} className="input" rows={3} value={row.courses}
              placeholder={"Giải tích 1; 3; 8.5"} onChange={(e) => onChange("courses", e.target.value)} />
          </div>
        </>
      )}
      {kind === "micro" && (
        <>
          {f("certificateName", "Tên chứng chỉ", { placeholder: "An toàn thông tin cơ bản" })}
          {f("result", "Kết quả", { placeholder: "Đạt" })}
        </>
      )}
    </div>
  );
}

/**
 * Cấp văn bằng theo LÔ: nhiều người nhận cùng một loại, một gốc Merkle, một giao dịch.
 * Chỉ số trạng thái do máy chủ gợi ý (`/issuer/status-list/free`) và được gán tăng dần
 * theo thứ tự dòng — hợp đồng đòi chỉ số tăng nghiêm ngặt.
 */
function IssueCard() {
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const tx = useChainTx();
  const { live } = useChainMode();
  const [done, setDone] = useState<{ count: number; root: string; txHash: string; submitted: boolean } | null>(null);
  const [vaultWarn, setVaultWarn] = useState<string | null>(null);
  // Lỗi kiểm khô theo chỉ số dòng (từ 0) và lỗi chung của lô.
  const [problemsByRow, setProblemsByRow] = useState<Record<number, string[]>>({});
  const [generalProblems, setGeneralProblems] = useState<string[]>([]);
  const problemCount = Object.values(problemsByRow).reduce((n, a) => n + a.length, 0) + generalProblems.length;
  // Dòng có người nhận không hợp lệ trên chuỗi (DID không có / không hoạt động / không khớp ví): bỏ được bằng một nút.
  // Chỉ số theo `rows` lúc bấm cấp; bỏ hay thêm dòng khác thì xoá đánh dấu để không lệch dòng.
  const [badRecipients, setBadRecipients] = useState<number[]>([]);

  const [vcType, setVcType] = useState<number>(1);
  // Chỉ hiện loại văn bằng đơn vị được phép cấp (mặt nạ trên chuỗi). Trước đây ô chọn liệt kê đủ 5 loại và mặc định
  // "Bằng cử nhân" kể cả với đơn vị chỉ được cấp chứng chỉ ⇒ giao dịch bị chuỗi từ chối. Không đọc được ⇒ hiện đủ.
  const myRole = useQuery({
    queryKey: ["issuer", "my-role", wallet?.address],
    queryFn: () => readRoleRecord(wallet!.address),
    enabled: !!wallet && live, staleTime: 60_000, retry: 2,
  });
  const allowed = issuableTypesFor(myRole.data ? myRole.data.vcTypeMask : null);
  useEffect(() => {
    if (!allowed.types.some((t) => t.bit === vcType)) setVcType(allowed.types[0]!.bit);
  }, [allowed.types, vcType]);
  // Để trống = văn bằng vĩnh viễn. Hợp lý với bằng tốt nghiệp, nhưng bảng điểm và
  // chứng chỉ vi mô thì nên có hạn (F-09). Một hạn chung cho cả lô.
  const [expiresAt, setExpiresAt] = useState("");
  const [rows, setRows] = useState<RecipientForm[]>([emptyRecipient()]);
  const kind = vcKindOf(vcType);

  const setRow = (i: number, k: keyof RecipientForm, v: string) =>
    setRows((rs) => rs.map((r, j) => (j === i ? { ...r, [k]: v } : r)));
  const clearMarks = () => { setProblemsByRow({}); setGeneralProblems([]); setBadRecipients([]); };
  const addRow = () => setRows((rs) => (rs.length >= MAX_BATCH_ITEMS ? rs : [...rs, emptyRecipient()]));
  const removeRow = (i: number) => { clearMarks(); setRows((rs) => (rs.length <= 1 ? rs : rs.filter((_, j) => j !== i))); };
  /** Bỏ mọi dòng có người nhận không hợp lệ; đơn vị cấp bấm cấp lại cho phần còn lại (không tự cấp). */
  const dropBadRecipients = () => {
    const bad = new Set(badRecipients);
    clearMarks();
    setRows((rs) => { const kept = rs.filter((_, j) => !bad.has(j)); return kept.length ? kept : [emptyRecipient()]; });
  };

  const firstProblem = rows.map((r, i) => {
    const p = recipientProblem(kind, r);
    return p ? `Dòng ${i + 1}: ${p}` : null;
  }).find(Boolean) ?? null;

  const issue = () => {
    if (!wallet) return;
    setDone(null);
    setVaultWarn(null);
    clearMarks();
    const snapshot = rows.map((r) => ({ ...r }));
    const type = vcType;
    const isLive = live;
    let batch: { root: string; items: Record<string, unknown>[] } | null = null;
    let holders: { holderDid: string; holderAddress: string }[] = [];

    const attempt = (exclude: Set<number>) => tx.runDetailed({
      fn: ENTRY.anchorBatch,
      args: async () => {
        if (snapshot.length < 1 || snapshot.length > MAX_BATCH_ITEMS) throw new Error(`Một lô có từ 1 đến ${MAX_BATCH_ITEMS} văn bằng`);
        snapshot.forEach((r, i) => {
          const p = recipientProblem(vcKindOf(type), r);
          if (p) throw new Error(`Dòng ${i + 1}: ${p}`);
        });
        // M-1 / A2 (GĐ4): kiểm DID từng người nhận với chuỗi TRƯỚC khi niêm phong, vì máy chủ không còn biết người nhận.
        // Kiểm HẾT mọi dòng rồi đánh dấu từng dòng lỗi (không dừng ở dòng đầu). Chuỗi không trả lời thì là lỗi chung
        // (thử lại sau), không đánh dấu dòng để không ai bỏ nhầm người nhận hợp lệ.
        const probs = await mapChunked(snapshot, 8, (r) => recipientChainProblem(r, isLive));
        const byRow: Record<number, string[]> = {};
        const bad: number[] = [];
        let unchecked = 0;
        probs.forEach((p, i) => {
          if (p === null) return;
          if (p === NO_CHAIN_CHECK) { unchecked++; return; }
          (byRow[i] ??= []).push(`Dòng ${i + 1}: ${p}`);
          bad.push(i);
        });
        if (bad.length || unchecked) {
          setProblemsByRow(byRow);
          setBadRecipients(bad);
          if (unchecked) setGeneralProblems([`${NO_CHAIN_CHECK} ở ${unchecked} dòng (nút chuỗi không trả lời). Thử lại sau.`]);
          throw new Error(bad.length
            ? `Có ${bad.length} người nhận không hợp lệ — xem từng dòng, hoặc bấm "Bỏ ${bad.length} dòng lỗi" rồi cấp lại`
            : NO_CHAIN_CHECK);
        }
        const indices = await takeFreeIndices(snapshot.length, { address: wallet.address, live: isLive, exclude });
        indices.forEach((x) => exclude.add(x));
        const built = snapshot.map((r, i) => ({ r, b: buildCredential(wallet, type, r, indices[i]!, expiresAt, null) }));
        // P3 + GĐ4: nội dung KHÔNG rời trình duyệt dạng rõ — niêm phong cho hộp thư mù của holder và
        // chính mình; phong bì đi thẳng trong thân yêu cầu cùng thẻ hộp thư và băm xác nhận.
        const sealed = await mapChunked(built, 8, ({ r, b }) =>
          sealCredential(b.vc, vcIdHash(b.vcId), r.holderAddress.trim(), wallet));
        holders = built.map(({ r }) => ({ holderDid: r.holderDid.trim(), holderAddress: r.holderAddress.trim() }));
        const { root, proofs } = buildTree(built.map(({ b }) => leafOf(b.contentHash)));
        batch = {
          root,
          items: built.map(({ b }, i) => ({
            vcId: b.vcId,
            statusIndex: indices[i]!,
            contentHash: b.contentHash,
            proofValue: b.proofValue,
            merkleProof: proofs[i]!,
            envelope: sealed[i]!.envelope,
            inboxTag: sealed[i]!.inboxTag,
            ackHash: sealed[i]!.ackHash,
            issuedAt: b.issuedAt,
            expiresAt: b.expiresIso,
          })),
        };
        // H-1: kiểm cục bộ + kiểm khô với backend TRƯỚC khi ký — lỗi thì dừng, chuỗi chưa bị đụng tới.
        const dry = { root, vcType: type, items: batch.items };
        const lp = localIndexProblem(wallet.address, snapshot.map((r) => r.holderAddress), dry);
        if (lp) throw new Error(lp);
        const chk = await api.post<BatchCheckResponse>("/issuer/credentials/check", dry);
        if (!chk.ok) {
          const byRow: Record<number, string[]> = {};
          const general: string[] = [];
          for (const p of chk.problems) {
            if (p.index == null) general.push(p.message);
            else (byRow[p.index] ??= []).push(`Dòng ${p.index + 1}: ${p.message}`);
          }
          setProblemsByRow(byRow);
          setGeneralProblems(general);
          throw new Error(`Lô có ${chk.problems.length} lỗi — xem từng dòng`);
        }
        return [hashArg(root), u64Arg(type), indices.map((x) => u64Arg(x))];
      },
      index: async (out) => {
        if (!batch) throw new Error("Thiếu dữ liệu lô — thử lại");
        let r: { root: string; count: number; vcIds: string[] };
        try {
          r = await postIndexWithPending<{ root: string; count: number; vcIds: string[] }>({
            owner: wallet.address,
            path: "/issuer/credentials",
            body: { txHash: out.hash, root: batch.root, vcType: type, items: batch.items },
            label: `Lô ${batch.items.length} văn bằng, gốc ${batch.root.slice(0, 12)}…`,
          });
        } finally {
          qc.invalidateQueries({ queryKey: ["issuer"] });
        }
        setDone({ count: r.count, root: r.root, txHash: out.hash, submitted: out.submitted });
        setVaultWarn(await vaultIssued(wallet, type, batch.root, out.hash, batch.items, holders));
        setRows([emptyRecipient()]);
        setExpiresAt("");
        qc.invalidateQueries({ queryKey: ["issuer"] });
        return r;
      },
    });
    void retryOnIndexUsed(attempt).then((exhausted) => {
      if (exhausted) setGeneralProblems([`Chuỗi vẫn báo chỉ số trạng thái đã dùng sau ${MAX_INDEX_RETRY} lần chọn lại — thử cấp lại sau ít phút.`]);
    });
  };

  return (
    <SignSheet tx={tx}>
      <h2 className="text-lg font-semibold">Lô văn bằng mới</h2>
      <p className="text-muted max-w-prose mt-1">
        Ký từng văn bằng bằng khoá riêng trong trình duyệt, mã hoá nội dung cho người nhận, rồi ghi lên chuỗi
        <strong> một gốc Merkle</strong> cho cả lô chỉ bằng một lần bấm. Tối đa {MAX_BATCH_ITEMS} văn bằng mỗi lô, cùng một loại.
      </p>
      <form className="mt-5 space-y-6" onSubmit={(e) => { e.preventDefault(); issue(); }}>
        <fieldset className="min-w-0">
          <legend className="text-base font-semibold mb-3">Loại văn bằng và hạn dùng</legend>
          <div className="grid md:grid-cols-2 gap-4">
            <div>
              <label className="label" htmlFor="vt">Loại văn bằng (cả lô)</label>
              <select id="vt" className="input" value={vcType} disabled={tx.busy}
                onChange={(e) => setVcType(Number(e.target.value))}>
                {allowed.types.map((t) => <option key={t.bit} value={t.bit}>{t.label}</option>)}
              </select>
              <p className="text-sm text-muted mt-1">
                {allowed.filtered
                  ? `Chỉ hiện loại đơn vị được phép cấp trên chuỗi: ${maskLabel(myRole.data!.vcTypeMask & ~VC_TYPE_DELEGATION)}.`
                  : myRole.isLoading ? "Đang đọc quyền cấp trên chuỗi…" : "Chuỗi sẽ từ chối loại văn bằng ngoài quyền của đơn vị."}
              </p>
            </div>
            <Field label="Hạn dùng (để trống = vĩnh viễn)" value={expiresAt} type="datetime-local"
              onChange={setExpiresAt}
              hint="Văn bằng tốt nghiệp thì để trống. Bảng điểm và chứng chỉ vi mô nên đặt hạn." />
          </div>
        </fieldset>

        {rows.map((row, i) => (
          <fieldset key={i} className="min-w-0 border border-rule rounded-sheet p-4">
            <legend className="text-base font-semibold px-1">Người nhận {i + 1}</legend>
            <RecipientFields kind={kind} row={row} onChange={(k, v) => setRow(i, k, v)} />
            {problemsByRow[i]?.length ? (
              <ul className="mt-3 text-sm text-son space-y-1" role="alert">
                {problemsByRow[i]!.map((m, j) => <li key={j}>{m}</li>)}
              </ul>
            ) : null}
            {rows.length > 1 && (
              <div className="mt-3">
                <button type="button" className="btn-quiet" disabled={tx.busy} onClick={() => removeRow(i)}>
                  Bỏ người nhận này
                </button>
              </div>
            )}
          </fieldset>
        ))}

        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className="btn-secondary" disabled={tx.busy || rows.length >= MAX_BATCH_ITEMS} onClick={addRow}>
            Thêm người nhận
          </button>
          <span className="text-sm text-muted">{rows.length} / {MAX_BATCH_ITEMS} văn bằng trong lô</span>
        </div>

        <div className="space-y-4">
          <button className="btn-primary" disabled={tx.busy || !!firstProblem}>
            {tx.busy ? tx.label : `Ký và cấp ${rows.length} văn bằng`}
          </button>
          {firstProblem && !tx.busy && <p className="text-sm text-muted">{firstProblem}</p>}
          {problemCount > 0 && !tx.busy && (
            <p className="text-sm text-muted">Lô có {problemCount} lỗi — xem từng dòng, sửa rồi ký lại.</p>
          )}
          {badRecipients.length > 0 && !tx.busy && (
            <div className="flex flex-wrap items-center gap-3">
              <button type="button" className="btn-secondary" onClick={dropBadRecipients}>
                Bỏ {badRecipients.length} dòng lỗi
              </button>
              <span className="text-sm text-muted">
                Bỏ các người nhận không có DID hợp lệ khỏi lô, rồi bấm ký và cấp cho {Math.max(rows.length - badRecipients.length, 0)} người còn lại.
              </span>
            </div>
          )}
          {generalProblems.length > 0 && (
            <Alert tone="bad" title="Lô không qua bước kiểm trước khi ký">
              <ul className="list-disc pl-5">
                {generalProblems.map((m, j) => <li key={j}>{m}</li>)}
              </ul>
            </Alert>
          )}
          <TxProgress tx={tx} okTitle="Đã cấp lô văn bằng" />
          {done && tx.step === "done" && (
            <Alert tone="ok" title={`Đã cấp ${done.count} văn bằng`}>
              Gốc Merkle của lô: <Mono value={done.root} />.
              {done.submitted && <> Giao dịch neo: <a className="link" href={explorerTxUrl(done.txHash)} target="_blank" rel="noreferrer">xem trên explorer</a>.</>}
            </Alert>
          )}
          {vaultWarn && tx.step === "done" && <Alert tone="warn" title="Két trên thiết bị">{vaultWarn}</Alert>}
        </div>
      </form>
    </SignSheet>
  );
}

/** Số văn bằng đã cấp mỗi trang (limit gửi lên máy chủ). */
const ISSUED_PAGE = PAGE_SIZE;

/** Số lô mỗi trang (máy chủ chặn limit > 20). */
const BATCH_PAGE = Math.min(PAGE_SIZE, 20);

/** Chuyển giữa xem từng văn bằng và xem theo lô. */
function ViewToggle({ view, onChange }: { view: "doc" | "lo"; onChange: (v: "doc" | "lo") => void }) {
  const opts: ["doc" | "lo", string][] = [["doc", "Từng văn bằng"], ["lo", "Theo lô"]];
  return (
    <div className="mb-4 flex flex-wrap gap-2" role="group" aria-label="Cách xem văn bằng đã cấp">
      {opts.map(([k, label]) => (
        <button key={k} type="button" className={view === k ? "btn-primary" : "btn-secondary"}
          aria-pressed={view === k} onClick={() => onChange(k)}>{label}</button>
      ))}
    </div>
  );
}

/**
 * F7: máy chủ không biết người nhận, nên két trống (đổi máy) thì cột "Người nhận" trống. Khôi phục lấy lại phong bì
 * từ máy chủ (còn tới 30 ngày sau khi người học nhận; chưa nhận thì còn tới hạn lưu) hoặc nhập tệp sao lưu két.
 */
function RecoverBar({ rows, holderOf }: { rows: Credential[]; holderOf: Map<string, string> | null }) {
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "warn" | "bad"; text: string } | null>(null);
  const missing = holderOf ? rows.filter((c) => !holderOf.has(c.vc_id)) : [];
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["issuer", "vault"] });
    window.dispatchEvent(new Event("vnu-vault"));
  };

  const recover = async () => {
    if (!wallet || busy) return;
    setBusy(true);
    setMsg(null);
    try {
      const r = await recoverIssued(missing, wallet);
      const lost = r.missing.length;
      const bad = r.failed.map((x) => `${x.vcId}: ${x.reason}`).join("; ");
      setMsg({
        tone: r.failed.length ? "warn" : lost ? "warn" : "ok",
        text: `Đã khôi phục ${r.restored.length}`
          + (lost ? `; ${lost} văn bằng máy chủ không còn phong bì (người học đã nhận quá 30 ngày, hoặc chưa nhận quá hạn lưu) — chỉ lấy lại được từ tệp sao lưu két` : "")
          + (r.failed.length ? `; ${r.failed.length} văn bằng không khôi phục được (${bad})` : "") + ".",
      });
      refresh();
    } catch (e) {
      setMsg({ tone: "bad", text: `Không khôi phục được: ${(e as Error).message}` });
    } finally {
      setBusy(false);
    }
  };
  const importFile = async (f: File | undefined) => {
    if (!wallet || !f) return;
    try {
      let file: VaultBackupFile;
      try {
        file = JSON.parse(await f.text()) as VaultBackupFile;
      } catch {
        throw new Error("Tệp không phải tệp sao lưu két VNU-Trust (không đọc được nội dung).");
      }
      const r = await openVault(wallet).importBackup(file);
      const why = r.rejected.map((x) => `${x.vcId}: ${x.reason}`).join("; ");
      setMsg({
        tone: r.rejected.length ? "warn" : "ok",
        text: `Đã nhập ${r.imported} văn bằng, từ chối ${r.rejected.length}.${why ? ` Lý do: ${why}` : ""}`,
      });
      refresh();
    } catch (e) {
      setMsg({ tone: "bad", text: `Không nhập được tệp: ${(e as Error).message}` });
    }
  };

  if (!missing.length && !msg) return null;
  return (
    <div className="mb-4 space-y-3">
      {missing.length > 0 && (
        <Alert tone="info" title={`${missing.length} văn bằng chưa có người nhận trên thiết bị này`}>
          <p>Máy chủ không biết người nhận; thông tin này chỉ nằm trong két trên thiết bị đã cấp.</p>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <button type="button" className="btn-secondary" disabled={busy || !wallet} onClick={() => void recover()}>
              {busy ? "Đang khôi phục…" : "Khôi phục từ máy chủ"}
            </button>
            <label className="btn-secondary cursor-pointer">
              Nhập tệp sao lưu két
              <input type="file" accept=".vnuvault,application/json" className="sr-only"
                onChange={(e) => { void importFile(e.target.files?.[0]); e.target.value = ""; }} />
            </label>
          </div>
        </Alert>
      )}
      {msg && <Alert tone={msg.tone} title="Khôi phục người nhận">{msg.text}</Alert>}
    </div>
  );
}

/** Xem văn bằng đã cấp theo lô: bảng lô, nút "Xem" mở danh sách văn bằng của lô ngay dưới dòng. */
function IssuedBatches({ holderOf }: { holderOf: Map<string, string> | null }) {
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ["issuer", "batches", page],
    queryFn: () => api.get<BatchPage>(`/issuer/batches?limit=${BATCH_PAGE}&offset=${page * BATCH_PAGE}`),
  });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <Alert tone="bad" title="Không đọc được danh sách lô">{(q.error as Error).message}</Alert>;
  const d = q.data;
  if (!d || (d.items.length === 0 && page === 0)) return <Empty title="Chưa có lô văn bằng nào" />;
  const pages = Math.max(1, Math.ceil(d.total / BATCH_PAGE));
  return (
    <div className="space-y-4">
      <BatchTable items={d.items}
        actions={(b) => (
          <button type="button" className="btn-quiet" aria-expanded={open === b.merkleRoot}
            onClick={() => setOpen(open === b.merkleRoot ? null : b.merkleRoot)}>
            {open === b.merkleRoot ? "Đóng" : "Xem"}
          </button>
        )}
        below={(b) => (open === b.merkleRoot ? <BatchVcs root={b.merkleRoot} holderOf={holderOf} /> : null)} />
      <Pager page={page} pages={pages} hasNext={(page + 1) * BATCH_PAGE < d.total} onPage={setPage} />
    </div>
  );
}

/** Danh sách văn bằng của một lô (lọc theo gốc Merkle, chỉ trong văn bằng của chính đơn vị). */
function BatchVcs({ root, holderOf }: { root: string; holderOf: Map<string, string> | null }) {
  const [page, setPage] = useState(0);
  const q = useQuery({
    queryKey: ["issuer", "credentials", "lo", root, page],
    queryFn: () => api.get<Credential[]>(`/issuer/credentials?merkleRoot=${root}&limit=${ISSUED_PAGE}&offset=${page * ISSUED_PAGE}`),
  });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <Alert tone="bad" title="Không mở được lô">{(q.error as Error).message}</Alert>;
  const rows = q.data ?? [];
  return (
    <div className="space-y-3">
      <RootHoldNote root={root} />
      <RecoverBar rows={rows} holderOf={holderOf} />
      <div className="overflow-x-auto">
        <table className="table">
          <thead><tr><th>Chỉ số trạng thái</th><th>Người nhận</th><th>Ngày cấp</th><th>Trạng thái</th></tr></thead>
          <tbody>
            {rows.map((c) => (
              <tr key={c.vc_id}>
                <td className="hex">{c.status_index ?? "không có"}</td>
                <td>
                  {holderOf?.get(c.vc_id)
                    ? <Mono value={holderOf.get(c.vc_id)!} />
                    : <span className="text-sm text-muted">chưa có trên thiết bị</span>}
                </td>
                <td>{new Date(c.issued_at).toLocaleDateString("vi-VN")}</td>
                <td><StatusBadge status={c.effective?.status ?? c.status} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} hasNext={rows.length >= ISSUED_PAGE} onPage={setPage} />
    </div>
  );
}

/** Danh sách văn bằng đã cấp, kèm thao tác tạm ngưng / thu hồi tự ký. */
function IssuedList({ onNew }: { onNew: () => void }) {
  const qc = useQueryClient();
  const tx = useChainTx();
  const [target, setTarget] = useState<Credential | null>(null);
  const [reissuing, setReissuing] = useState<Credential | null>(null);
  const [reason, setReason] = useState<number | null>(null);
  const [kind, setKind] = useState<"revoke" | "suspend">("suspend");
  const { wallet } = useWallet();

  const [page, setPage] = useState(0);
  const list = useQuery({
    queryKey: ["issuer", "credentials", page],
    queryFn: () => api.get<Credential[]>(`/issuer/credentials?limit=${ISSUED_PAGE}&offset=${page * ISSUED_PAGE}`),
  });
  // GĐ4: máy chủ không biết người nhận; cột "Người nhận" ghép từ két của đơn vị cấp trên thiết bị này.
  const held = useQuery({
    queryKey: ["issuer", "vault", wallet?.address],
    queryFn: () => openVault(wallet!).list("issuer"),
    enabled: !!wallet, retry: false,
  });
  const holderOf = new Map<string, string>((held.data ?? []).map((r: VaultRecord) => [r.vcId, r.meta.holderDid]));
  const [view, setView] = useState<"doc" | "lo">("doc");

  const act = (k: "revoke" | "suspend") => {
    // Chỉ số bắt đầu từ 0: kiểm `== null`, không kiểm truthy (chỉ số 0 là falsy).
    if (target?.status_index == null || reason === null) return;
    const rc = reason;
    setKind(k);
    // Danh sách trạng thái là của ĐƠN VỊ ĐÃ CẤP văn bằng, không phải của người ký.
    const idx = [u64Arg(target.status_index)];
    void runWithReason(tx, {
      coded: { fn: k === "revoke" ? ENTRY.statusRevokeCoded : ENTRY.statusSuspendCoded, args: [target.issuer_address, idx, rc] },
      legacy: { fn: k === "revoke" ? ENTRY.statusRevoke : ENTRY.statusSuspend, args: [target.issuer_address, idx, bytesArg(reasonLabel(rc))] },
      index: async (out, coded) => {
        const r = await api.post(
          `/issuer/credentials/${encodeURIComponent(target.vc_id)}/${k}`,
          { ...reasonBody(rc, coded), txHash: out.hash },
        );
        setTarget(null); setReason(null);
        qc.invalidateQueries({ queryKey: ["issuer"] });
        return r;
      },
    });
  };

  if (view === "lo") {
    return (
      <Section title="Văn bằng đã cấp">
        <ViewToggle view={view} onChange={setView} />
        <IssuedBatches holderOf={held.isSuccess ? holderOf : null} />
      </Section>
    );
  }
  if (list.isLoading) return <Spinner />;
  if (!list.data?.length && page > 0) {
    return (
      <Section title="Văn bằng đã cấp">
        <Alert tone="info">Không còn văn bằng ở trang này.</Alert>
        <Pager page={page} hasNext={false} onPage={setPage} />
      </Section>
    );
  }
  if (!list.data?.length) {
    return (
      <Empty title="Chưa cấp văn bằng nào"
        hint="Văn bằng bạn cấp sẽ hiện ở đây, kèm nút đổi trạng thái và cấp lại."
        action={<button type="button" className="btn-secondary" onClick={onNew}>Cấp văn bằng mới</button>} />
    );
  }

  const okTitle = kind === "revoke" ? "Đã thu hồi văn bằng" : "Đã tạm ngưng văn bằng";

  return (
    <Section title="Văn bằng đã cấp">
      <ViewToggle view={view} onChange={setView} />
      <RecoverBar rows={list.data} holderOf={held.isSuccess ? holderOf : null} />
      <div className="overflow-x-auto">
        <table className="table">
          <thead>
            <tr>
              <th>Văn bằng</th><th>Người nhận</th><th>Chỉ số trạng thái</th>
              <th>Ngày cấp</th><th>Trạng thái</th><th></th>
            </tr>
          </thead>
          <tbody>
            {list.data.map((c) => {
              // M-2: trạng thái hiệu lực (đọc từ chuỗi) quyết định hiển thị và nút; backend cũ thì rơi về `status`.
              const st = c.effective?.status ?? c.status;
              return (
              <tr key={c.vc_id}>
                {/* P3: máy chủ chỉ giữ loại + ngày; tên đầy đủ nằm trong phong bì mã hoá. */}
                <td className="font-semibold">{maskLabel(c.vc_type)}</td>
                <td>
                  {holderOf.get(c.vc_id)
                    ? <Mono value={holderOf.get(c.vc_id)!} />
                    : <span className="text-sm text-muted">chưa có trên thiết bị</span>}
                </td>
                <td className="hex">{c.status_index ?? "không có"}</td>
                <td>{new Date(c.issued_at).toLocaleDateString("vi-VN")}</td>
                <td><StatusBadge status={st} /></td>
                <td className="text-right whitespace-nowrap space-x-1">
                  {c.replaced_by_vc_id && <Badge tone="muted">đã cấp lại</Badge>}
                  {st === "active" && !c.replaced_by_vc_id && c.status_index != null && (
                    <button type="button" className="btn-quiet"
                      onClick={() => { setReissuing(c); setTarget(null); }}>
                      Cấp lại
                    </button>
                  )}
                  {st !== "revoked" && (
                    <button type="button" className="btn-quiet" disabled={st === "unknown"}
                      title={st === "unknown" ? "Không đọc được trạng thái trên chuỗi lúc này — thử lại sau" : undefined}
                      onClick={() => { setTarget(c); setReissuing(null); setReason(null); tx.reset(); }}>
                      Đổi trạng thái
                    </button>
                  )}
                </td>
              </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <Pager page={page} hasNext={list.data.length >= ISSUED_PAGE} onPage={setPage} />

      {target && (
        <SignSheet tx={tx} className="mt-5">
          <h3 className="text-base font-semibold">Đổi trạng thái văn bằng</h3>
          <p className="mt-2">
            Văn bằng <Mono value={target.vc_id} />, chỉ số trạng thái{" "}
            <span className="hex">{target.status_index ?? "không có"}</span>.
          </p>

          {target.status_index == null ? (
            <div className="mt-4">
              <Alert tone="warn" title="Không thao tác trên chuỗi được">
                Bản ghi này không có chỉ số trạng thái (thuộc gói hợp đồng cũ), nên không thu hồi hay
                tạm ngưng trên chuỗi được.
              </Alert>
            </div>
          ) : (
            <div className="mt-4 space-y-4">
              <ReasonSelect label="Lý do (ghi mã lên chuỗi và vào nhật ký kiểm toán)" value={reason} onChange={setReason} />
              <div className="flex flex-wrap gap-3">
                <button className="btn-secondary" type="button"
                  disabled={reason === null || tx.busy || (target.effective?.status ?? target.status) !== "active"}
                  onClick={() => act("suspend")}>Ký và tạm ngưng</button>
                <button className="btn-danger" type="button"
                  disabled={reason === null || tx.busy || (target.effective?.status ?? target.status) === "unknown"}
                  onClick={() => act("revoke")}>Ký và thu hồi</button>
                <button className="btn-quiet" type="button"
                  onClick={() => setTarget(null)}>Đóng</button>
              </div>
              <p className="text-sm text-muted">
                Thu hồi là vĩnh viễn; tạm ngưng thì quản trị viên kích hoạt lại được. Đơn vị cấp bằng <strong>không</strong> tự
                kích hoạt lại được văn bằng đã tạm ngưng, để không ai tự ngưng rồi tự bật mà né kiểm toán.
              </p>
              <TxProgress tx={tx} okTitle={okTitle} />
            </div>
          )}
        </SignSheet>
      )}

      {!target && <div className="mt-4"><TxProgress tx={tx} okTitle={okTitle} /></div>}
      {reissuing && <ReissuePanel old={reissuing} onClose={() => setReissuing(null)} />}
    </Section>
  );
}

interface Migration { old_address: string; new_address: string; old_did: string; new_did: string; note: string }

/**
 * Cấp lại văn bằng (reissue_vc, C3): MỘT giao dịch cấp văn bằng mới, thu hồi văn
 * bằng cũ với lý do "replaced" và ghi liên kết cũ → mới trên chuỗi. Người xác
 * minh văn bằng cũ sẽ thấy "đã được thay bằng …".
 *
 * Holder mất khoá (P4.2): admin khoá/thu hồi DID cũ và ghi nhận ví mới; khi đó
 * bảng này đề xuất ví mới. Hợp đồng chỉ cho đổi holder khi DID cũ không còn
 * hoạt động — issuer không chuyển được văn bằng của một người đang dùng ví.
 */
function ReissuePanel({ old, onClose }: { old: Credential; onClose: () => void }) {
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const tx = useChainTx();
  const { live } = useChainMode();
  const [indexExhausted, setIndexExhausted] = useState(false);
  const kind = vcKindOf(old.vc_type);
  const [form, setForm] = useState<RecipientForm>({ ...emptyRecipient(), year: "" });
  const [expiresAt, setExpiresAt] = useState("");
  const [vaultWarn, setVaultWarn] = useState<string | null>(null);
  const set = (k: keyof RecipientForm, v: string) => setForm((f) => ({ ...f, [k]: v }));
  // GĐ4: người nhận cũ lấy từ két của đơn vị cấp (máy chủ không còn biết). Không có trong két
  // (cấp từ máy khác, hoặc issuer cha) thì phải nhập tay.
  const rec = useQuery({
    queryKey: ["issuer", "vault-record", wallet?.address, old.vc_id],
    queryFn: () => openVault(wallet!).get("issuer", old.vc_id),
    enabled: !!wallet, retry: false, staleTime: Infinity,
  });
  const oldHolder = rec.data?.meta.holderAddress ?? null;
  useEffect(() => {
    const m = rec.data?.meta;
    if (!m) return;
    setForm((f) => (f.holderAddress ? f : { ...f, holderAddress: m.holderAddress ?? "", holderDid: m.holderDid }));
  }, [rec.data]);
  // P3: điền sẵn bằng cách GIẢI MÃ văn bằng cũ — issuer đã cấp là một người nhận của
  // phong bì. Issuer cha (không phải người nhận) thì nhập lại từ hồ sơ gốc.
  const opened = useQuery({
    queryKey: ["issuer", "open", old.vc_id],
    queryFn: () => openRecord(rec.data!, wallet!),
    enabled: !!wallet && !!rec.data, retry: false, staleTime: Infinity,
  });
  useEffect(() => {
    if (!opened.data) return;
    const subj = disclosedSubject(opened.data.plain);
    // Giữ ví/DID người nhận đang nhập (có thể đã đổi sang ví mới); chỉ điền phần nội dung.
    setForm((f) => ({ ...recipientFromSubject(subj, f.holderAddress, f.holderDid) }));
  }, [opened.data]);
  const migration = useQuery({
    queryKey: ["issuer", "migration", oldHolder],
    queryFn: () => api.get<Migration | null>(`/issuer/holders/${oldHolder}/migration`),
    enabled: !!oldHolder,
  });
  const movedTo = migration.data ?? null;
  const changingHolder = !!oldHolder && form.holderAddress.trim().toLowerCase() !== oldHolder.toLowerCase();

  const problem = recipientProblem(kind, form);

  const reissue = () => {
    if (!wallet || old.status_index == null) return;
    setVaultWarn(null);
    const snap = { ...form };
    const isLive = live;
    const wasHolder = oldHolder;
    let sent: { root: string; item: Record<string, unknown> } | null = null;
    setIndexExhausted(false);
    const attempt = (exclude: Set<number>) => tx.runDetailed({
      fn: ENTRY.reissue,
      args: async () => {
        const p = recipientProblem(kind, snap);
        if (p) throw new Error(p);
        // Thay cho kiểm 409 của máy chủ cũ: đổi sang ví khác chỉ được khi DID của ví cũ không còn hoạt động.
        // Không live (VERIFY_ONCHAIN=false) thì không có chuỗi để hỏi, bỏ qua kiểm này; hợp đồng vẫn chặn khi lên chuỗi.
        if (isLive && wasHolder && snap.holderAddress.trim().toLowerCase() !== wasHolder.toLowerCase()) {
          const oldActive = await chainViews().hasActiveDid(wasHolder);
          if (oldActive === null) throw new Error("Không kiểm được DID của ví cũ trên chuỗi");
          if (oldActive) {
            throw new Error("DID của ví cũ vẫn đang hoạt động nên chưa đổi sang ví khác được. Hãy nhờ quản trị viên khoá hoặc thu hồi DID cũ.");
          }
        }
        const rp = await recipientChainProblem(snap, isLive);
        if (rp) throw new Error(rp);
        const [newIdx] = await takeFreeIndices(1, { address: wallet.address, live: isLive, exclude });
        exclude.add(newIdx!);
        const built = buildCredential(wallet, old.vc_type, snap, newIdx!, expiresAt, old.vc_id);
        const sealed = await sealCredential(built.vc, vcIdHash(built.vcId), snap.holderAddress.trim(), wallet);
        // Cây một lá: gốc = lá, bằng chứng rỗng.
        const { root, proofs } = buildTree([leafOf(built.contentHash)]);
        sent = {
          root,
          item: {
            vcId: built.vcId,
            statusIndex: newIdx!,
            contentHash: built.contentHash,
            proofValue: built.proofValue,
            merkleProof: proofs[0]!,
            envelope: sealed.envelope,
            inboxTag: sealed.inboxTag,
            ackHash: sealed.ackHash,
            issuedAt: built.issuedAt,
            expiresAt: built.expiresIso,
          },
        };
        // H-1: kiểm cục bộ + kiểm khô với backend TRƯỚC khi ký — lỗi thì dừng, chuỗi chưa bị đụng tới.
        const dry = { root, vcType: old.vc_type, item: sent.item };
        const lp = localIndexProblem(wallet.address, [snap.holderAddress], dry);
        if (lp) throw new Error(lp);
        await api.post(`/issuer/credentials/${encodeURIComponent(old.vc_id)}/reissue/check`, dry);
        // Chỉ số cũ nằm trong danh sách của ĐƠN VỊ ĐÃ CẤP văn bằng cũ (có thể là đơn vị cấp dưới).
        return [hashArg(root), u64Arg(old.vc_type), u64Arg(newIdx!), old.issuer_address, u64Arg(old.status_index!)];
      },
      index: async (out) => {
        if (!sent || !wallet) throw new Error("Thiếu dữ liệu cấp lại — thử lại");
        try {
          const res = await postIndexWithPending<Credential>({
            owner: wallet.address,
            path: `/issuer/credentials/${encodeURIComponent(old.vc_id)}/reissue`,
            body: { txHash: out.hash, root: sent.root, vcType: old.vc_type, item: sent.item },
            label: `Cấp lại văn bằng ${old.vc_id}`,
          });
          setVaultWarn(await vaultIssued(wallet, old.vc_type, sent.root, out.hash, [sent.item],
            [{ holderDid: snap.holderDid.trim(), holderAddress: snap.holderAddress.trim() }]));
          return res;
        } finally {
          qc.invalidateQueries({ queryKey: ["issuer"] });
        }
      },
    });
    void retryOnIndexUsed(attempt).then((exhausted) => { if (exhausted) setIndexExhausted(true); });
  };

  return (
    <SignSheet tx={tx} className="mt-5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-base font-semibold">Cấp lại văn bằng</h3>
          <p className="mt-2 max-w-prose">
            Cấp lại văn bằng <Mono value={old.vc_id} />, chỉ số trạng thái <span className="hex">{old.status_index}</span>.
            Văn bằng cũ sẽ bị thu hồi với lý do đã được thay thế, trong cùng giao dịch.
          </p>
        </div>
        <button type="button" className="btn-quiet" onClick={onClose}>Đóng</button>
      </div>

      <div className="mt-4 space-y-4">
        {rec.isSuccess && !rec.data && (
          <Alert tone="warn" title="Văn bằng này không có trong két trên thiết bị">
            Máy chủ không lưu người nhận nên không tự điền được. Hãy nhập địa chỉ ví, DID và nội dung người nhận
            từ hồ sơ gốc. Nếu đổi sang ví khác, hãy chắc chắn DID của ví cũ đã bị khoá hoặc thu hồi.
          </Alert>
        )}
        {opened.isError && (
          <Alert tone="warn" title="Không giải mã được văn bằng cũ">
            Ví này không nằm trong danh sách người đọc của văn bằng cũ (thường gặp khi bạn là đơn vị
            cấp trên). Hãy nhập lại nội dung từ hồ sơ gốc.
          </Alert>
        )}
        {opened.data && opened.data.problems.length > 0 && (
          <Alert tone="bad" title="Văn bằng cũ không khớp bản neo">{opened.data.problems.join("; ")}</Alert>
        )}
        {movedTo && !changingHolder && (
          <Alert tone="info" title="Người học đã chuyển sang ví mới">
            Quản trị viên đã ghi nhận ví <Mono value={movedTo.new_address} /> thay cho ví cũ ({movedTo.note}).{" "}
            <button type="button" className="link"
              onClick={() => setForm((f) => ({ ...f, holderAddress: movedTo.new_address, holderDid: movedTo.new_did }))}>
              Cấp sang ví mới
            </button>
          </Alert>
        )}

        <RecipientFields kind={kind} row={form} onChange={set}
          hintAddress={changingHolder ? "Đổi ví chỉ được khi DID của ví cũ đã bị khoá hoặc thu hồi." : "Giữ nguyên ví nếu người học vẫn dùng ví cũ."} />
        <div className="grid md:grid-cols-2 gap-4">
          <Field label="Loại văn bằng (giữ nguyên)" value={maskLabel(old.vc_type)} onChange={() => {}} disabled />
          <Field label="Hạn dùng (để trống = vĩnh viễn)" value={expiresAt} type="datetime-local"
            onChange={setExpiresAt} />
        </div>
        {problem && !tx.busy && <p className="text-sm text-muted">{problem}</p>}
        <button className="btn-primary" type="button" disabled={tx.busy || !wallet || !!problem} onClick={reissue}>
          {tx.busy ? tx.label : "Ký và cấp lại"}
        </button>
        <TxProgress tx={tx} okTitle="Đã cấp lại văn bằng" />
        {indexExhausted && !tx.busy && (
          <Alert tone="bad" title="Chỉ số trạng thái bị trùng">
            {`Chuỗi vẫn báo chỉ số trạng thái đã dùng sau ${MAX_INDEX_RETRY} lần chọn lại — thử cấp lại sau ít phút.`}
          </Alert>
        )}
        {vaultWarn && tx.step === "done" && <Alert tone="warn" title="Két trên thiết bị">{vaultWarn}</Alert>}
      </div>
    </SignSheet>
  );
}
