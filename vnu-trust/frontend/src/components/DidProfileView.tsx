import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type ResolvedDid } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useChainMode, useMe } from "../hooks/useChain";
import { VIEW, view, chainConfigured } from "../lib/chain";
import {
  approvedName, checkProfileAgainstChain, deriveProfile, didDocumentKey, keyFromVerificationMethod, needsProfileUpdate, normAddress, profileRecheckMs,
  readIdentity, readRoleRecord,
  type CheckState, type DidProfile, type RoleRecord,
} from "../lib/didProfile";
import { chainViews } from "../lib/verify";
import { Alert, Badge, Mono, Row, roleLabel } from "./ui";

type Json = Record<string, unknown>;

/** Liên kết xem nội dung theo CID trên cổng IPFS (cấu hình bằng VITE_IPFS_GATEWAY, mặc định Pinata). */
export function ipfsUrl(cid: string): string {
  const gw = String(import.meta.env.VITE_IPFS_GATEWAY ?? "https://gateway.pinata.cloud/ipfs").replace(/\/$/, "");
  return `${gw}/${encodeURIComponent(cid)}`;
}

export function IpfsLink({ cid }: { cid: string }) {
  return (
    <a className="link text-sm" href={ipfsUrl(cid)} target="_blank" rel="noopener noreferrer">Xem trên IPFS</a>
  );
}

/** Địa chỉ chủ DID suy từ chuỗi `did:vnu:0x…`; không suy được thì "". */
export function didOwnerAddress(did: string): string {
  const m = /0x[0-9a-fA-F]{1,64}/.exec(did);
  return m ? normAddress(m[0]) : "";
}

/** Khối "vnu:profile" của tài liệu DID; không có (hoặc sai dạng) thì null. */
export function profileOf(doc: unknown): Partial<DidProfile> | null {
  if (typeof doc !== "object" || doc === null) return null;
  const p = (doc as Json)["vnu:profile"];
  return typeof p === "object" && p !== null && !Array.isArray(p) ? (p as Partial<DidProfile>) : null;
}

/** Giây Unix → dd/MM/yyyy HH:mm (giờ máy). */
export function fmtTime(sec: unknown): string {
  if (typeof sec !== "number" || !Number.isFinite(sec) || sec <= 0) return "Không rõ";
  const d = new Date(sec * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getDate())}/${p(d.getMonth() + 1)}/${d.getFullYear()} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** Tài liệu DID của chính ví đang mở. Cùng khoá truy vấn với DidCard để dùng chung bộ đệm. */
export function useSelfDid() {
  const { wallet } = useWallet();
  return useQuery({
    queryKey: ["did", "self", wallet?.address],
    queryFn: () => api.getAnonymous<ResolvedDid>(`/did/by-address/${wallet!.address}`),
    enabled: Boolean(wallet),
    retry: false,
  });
}

interface ChainGrant {
  record: RoleRecord;
  delegator: string | null;
  rootAdmin: string;
  approvalDoc: { name?: string; code?: string } | null;
}

/**
 * Quyền hiện hành của ví đọc từ chuỗi (get_role, get_identity cho người uỷ quyền, get_root_admin; ba lời gọi, băm chứng thư
 * nằm sẵn trong get_role) kèm chứng thư phê duyệt. Chứng thư chỉ được dùng để điền sẵn tên khi băm của nó khớp băm đã neo trên chuỗi
 * (giống checkIssuerName ở verify.ts); lỗi tải chứng thư không làm hỏng việc, chỉ mất phần điền sẵn.
 */
async function readGrant(address: string): Promise<ChainGrant | null> {
  const addr = normAddress(address);
  const record = await readRoleRecord(addr);
  if (!record) return null;
  const delegator = (await readIdentity(addr)).parent;
  const root = await view<unknown[]>(VIEW.getRootAdmin, []);
  const rootAdmin = normAddress(root?.[0]);
  let approvalDoc: ChainGrant["approvalDoc"] = null;
  if (record.delegationCid) {
    try {
      // v3 bỏ get_info: băm chứng thư nằm trong RoleRecord, đã đọc cùng lần get_role ở trên.
      const hash = record.delegationHash ?? "";
      const doc = await api.getAnonymous<Json>(`/approvals/${encodeURIComponent(record.delegationCid)}`);
      // Cùng quy tắc với verify.ts (băm, loại, chủ thể, người ký, chữ ký, tên).
      approvalDoc = await approvedName(doc, addr, { hash, approvedBy: record.approvedBy },
        async (by) => didDocumentKey((await api.getAnonymous<ResolvedDid>(`/did/by-address/${by}`)).document), chainViews());
    } catch {
      approvalDoc = null;
    }
  }
  return { record, delegator, rootAdmin, approvalDoc };
}

/**
 * Trạng thái hồ sơ DID của ví đang mở: hồ sơ suy từ chuỗi và có cần cập nhật không.
 * Chỉ chạy khi ví đang là quản trị viên/đơn vị cấp hoạt động và có nối chuỗi.
 */
export function useProfileState() {
  const { wallet } = useWallet();
  const me = useMe();
  const { live } = useChainMode();
  const self = useSelfDid();
  const on = me.data?.onChain;
  const isAdmin = Boolean(on?.isActiveAdmin);
  const isIssuer = Boolean(on?.isActiveIssuer);
  const enabled = Boolean(wallet) && (isAdmin || isIssuer) && live && chainConfigured();
  const grant = useQuery({
    queryKey: ["did", "profile-grant", wallet?.address, isAdmin, isIssuer],
    queryFn: () => readGrant(wallet!.address),
    enabled,
    retry: 3, retryDelay: 3000,
    staleTime: 10_000,
  });

  const doc = (self.data?.document ?? null) as Json | null;
  const g = grant.data ?? null;
  const profile: DidProfile | null =
    enabled && wallet && g
      ? deriveProfile({
          address: wallet.address, isActiveAdmin: isAdmin, isActiveIssuer: isIssuer, record: g.record,
          rootAdmin: g.rootAdmin, delegator: g.delegator, approvalDoc: g.approvalDoc,
          prevProfile: profileOf(doc), entityLabel: me.data?.entity.label,
        })
      : null;
  // Chưa có DID thì chưa có gì để cập nhật (phải đăng ký trước); DID không hoạt động hoặc tài liệu lệch bản neo
  // thì không mời cập nhật (DidCard cũng sẽ từ chối ký).
  const needsUpdate = Boolean(
    profile && doc && typeof doc === "object" && self.data &&
      self.data.status === "active" && self.data.integrityOk !== false &&
      needsProfileUpdate(doc, {
        role: profile.role, grantedBy: profile.grantedBy, grantedAt: profile.grantedAt, roleVersion: profile.roleVersion,
      }),
  );
  return { live, enabled, self, doc, profile, grant, needsUpdate, loading: self.isLoading || grant.isLoading };
}

/** Dải nhắc ngắn ở trang Quản trị / Cấp văn bằng. */
export function ProfileUpdateBanner() {
  const st = useProfileState();
  if (!st.needsUpdate) return null;
  return (
    <Alert tone="warn">
      Hồ sơ DID chưa ghi quyền được cấp — cập nhật ở trang <Link className="link" to="/account">Tài khoản</Link>.
    </Alert>
  );
}

/** Nhãn đối chiếu một trường hồ sơ với chuỗi. */
export function CheckBadge({ state, loading }: { state: CheckState | undefined; loading?: boolean }) {
  if (loading) return <Badge tone="muted">Đang kiểm…</Badge>;
  if (state === "match") return <Badge tone="ok">Khớp chuỗi</Badge>;
  if (state === "mismatch") return <Badge tone="bad">Không khớp chuỗi</Badge>;
  return <Badge tone="muted">Chưa kiểm được</Badge>;
}

const str = (x: unknown): string => (typeof x === "string" ? x : "");

/**
 * Khối "Hồ sơ DID" dùng chung (tra cứu, thẻ DID, tab Danh tính). Tài liệu không có "vnu:profile"
 * thì không hiện gì. Tên/mã do chủ DID tự khai; các trường quyền được trình duyệt tự đối chiếu
 * với chuỗi, không tin tài liệu.
 */
export default function DidProfileView({ document, did }: { document: unknown; did: string }) {
  const profile = profileOf(document);
  const address = didOwnerAddress(did);
  const check = useQuery({
    queryKey: ["did", "profile-check", address, profile?.role, profile?.grantedBy, profile?.grantedAt, profile?.roleVersion],
    queryFn: () => checkProfileAgainstChain(profile!, address),
    enabled: Boolean(profile) && address !== "",
    retry: false,
    refetchInterval: (q) => profileRecheckMs(q.state.data, q.state.dataUpdateCount),
    staleTime: 10_000,
  });
  if (!profile) return null;

  const c = check.data;
  const vms = (document as Json).verificationMethod;
  const key = Array.isArray(vms) ? keyFromVerificationMethod(vms[0]) : null;
  const grantedBy = str(profile.grantedBy);
  const name = str(profile.name);
  const code = str(profile.code);
  const approvalCid = str(profile.approvalCid);

  return (
    <div className="mt-4 pt-4 border-t border-rule space-y-3">
      <h3 className="text-base font-semibold">Hồ sơ DID</h3>
      <dl className="space-y-3">
        <Row label="Tên">
          {name ? <>{name} <span className="text-sm text-muted">(do chủ DID khai)</span></> : <span className="text-muted">Không ghi</span>}
        </Row>
        {code && <Row label="Mã">{code} <span className="text-sm text-muted">(do chủ DID khai)</span></Row>}
        <Row label="Vai trò">
          <span className="inline-flex flex-wrap items-center gap-2">
            {roleLabel(str(profile.role))}<CheckBadge state={c?.role} loading={check.isLoading} />
          </span>
        </Row>
        <Row label="Được cấp bởi">
          <span className="inline-flex flex-wrap items-center gap-2">
            {grantedBy ? <Mono value={grantedBy} /> : "Không rõ"}
            {profile.grantedByRole && <span className="text-sm text-muted">({roleLabel(str(profile.grantedByRole))})</span>}
            <CheckBadge state={c?.grantedBy} loading={check.isLoading} />
          </span>
        </Row>
        <Row label="Thời điểm cấp">
          <span className="inline-flex flex-wrap items-center gap-2">{fmtTime(profile.grantedAt)}<CheckBadge state={c?.grantedAt} loading={check.isLoading} /></span>
        </Row>
        <Row label="Phiên bản quyền">
          <span className="inline-flex flex-wrap items-center gap-2">
            {typeof profile.roleVersion === "number" ? profile.roleVersion : "Không rõ"}<CheckBadge state={c?.roleVersion} loading={check.isLoading} />
          </span>
        </Row>
        {approvalCid && (
          <Row label="Chứng thư phê duyệt">
            <span className="inline-flex flex-wrap items-center gap-2"><Mono value={approvalCid} /><IpfsLink cid={approvalCid} /></span>
          </Row>
        )}
        {key && <Row label="Khoá công khai"><Mono value={key} /></Row>}
      </dl>
    </div>
  );
}
