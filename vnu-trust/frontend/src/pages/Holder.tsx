import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import QRCode from "qrcode";
import { api, type Credential, type EffectiveStatus, type ShareToken } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useTitle } from "../hooks/useTitle";
import { openPlains, usePickedPlains } from "../hooks/usePickedPlains";
import { sha3_256Hex } from "../lib/wallet";
import { directoryKey, openRecord, sealPresentation, type OpenedCredential } from "../lib/vcStore";
import { openVault, vaultIdentityKey, type VaultBackupFile, type VaultMeta, type VaultRecord } from "../lib/vault";
import { syncInbox, reackAll, getEscrow, setEscrow } from "../lib/inbox";
import { downloadVaultBackup } from "../lib/backup";
import { MAX_DOMAIN_LEN } from "../lib/dataIntegrity";
import { bitsAt, chainViews, inBatch, issuerKeyCandidates, newChallenge, presentationPayload, readBatchStatuses, resetChainBreaker, rootKey, statusRetryDelay, STATUS_RETRY_MS, type BatchStatus, type ChainViews, type IssuerKeys, type SharePayload } from "../lib/verify";
import { vaultTitle } from "../lib/vcDisplay";
import { isSelective, selectDisclosures } from "../lib/selectiveDisclosure";
import { buildShareLink, shareQrFileName } from "../lib/qrShare";
import { REQUEST_PATH } from "../lib/vpRequest";
import { explorerTxUrl } from "../lib/chain";
import { Section, Ledger, StatusBadge, Alert, Spinner, Empty, Mono, Badge } from "../components/ui";
import { SplitPane } from "../components/Tabs";
import Rosette from "../components/Rosette";
import Pager from "../components/Pager";
import PendingCredentials from "../components/PendingCredentials";
import { setPrintJob, type PrintItem } from "./PrintCredential";
import DisclosurePicker from "../components/DisclosurePicker";
import { PAGE_SIZE } from "../lib/pageSize";

/** Hộp thư được kiểm lại mỗi 5 phút khi trang đang mở. */
const SYNC_EVERY_MS = 5 * 60_000;

/** Máy chủ từ chối bản trình bày quá 20 văn bằng. */
export const MAX_SHARE_VCS = 20;

/** Số văn bằng mỗi trang trong két. */
const VAULT_PAGE = PAGE_SIZE;

/** Số liên kết chia sẻ mỗi trang (limit gửi lên máy chủ). */
const SHARES_PAGE = PAGE_SIZE;

/** Khoá công khai của các đơn vị cấp (danh bạ công khai, kèm khoá cũ theo chuỗi). Không tin máy chủ: verify.ts kiểm khoá với chuỗi. */
export async function issuerKeysOf(addrs: string[]): Promise<IssuerKeys> {
  const out: IssuerKeys = new Map();
  for (const addr of new Set(addrs)) {
    out.set(addr, await issuerKeyCandidates(addr, await directoryKey(addr)));
  }
  return out;
}

/** Bản ghi trong két → dạng Credential để dùng lại giao diện danh sách; trạng thái do chuỗi quyết định. */
function credentialOfRecord(r: VaultRecord, st: EffectiveStatus): Credential {
  const m = r.meta;
  return {
    vc_id: r.vcId, issuer_did: m.issuerDid, issuer_address: m.issuerAddress,
    vc_type: m.vcType, content_hash: m.contentHash, proof_value: m.proofValue, status_index: m.statusIndex,
    merkle_root: m.merkleRoot, merkle_proof: m.merkleProof, anchor_tx_hash: m.anchorTxHash,
    status: "active", status_reason: null, issued_at: m.issuedAt, expires_at: m.expiresAt,
    tx_hash: m.anchorTxHash ?? "",
    effective: { status: st, source: "chain", drift: false },
  };
}

/**
 * Trạng thái hiệu lực của một văn bằng trong két từ trạng thái lô đã đọc (`batches`, khoá = `rootKey`): thu hồi / tạm ngưng
 * là bit (chỉ số - start) trong lát của CHÍNH lô, lô bị tạm giữ ⇒ tạm ngưng. Chuỗi không trả lời (không có lô, lát sai
 * độ dài) hoặc chỉ số ngoài dải lô ⇒ "unknown", không bao giờ coi là còn hiệu lực.
 */
export function statusOfMeta(m: VaultMeta, batches: Map<string, BatchStatus | null>): EffectiveStatus {
  if (!m.merkleRoot || m.statusIndex == null) return "unknown";
  const b = batches.get(rootKey(m.merkleRoot) ?? "");
  if (!b) return "unknown";
  // Lô không có trên chuỗi là chưa biết (không phải thu hồi): không gán nhãn "thu hồi" khi chuỗi không xác nhận.
  if (!b.exists) return "unknown";
  if (b.revoked) return "revoked";
  if (!inBatch(b, m.statusIndex)) return "unknown";
  const bit = bitsAt(b, m.statusIndex);
  if (!bit) return "unknown";
  if (bit.revoked) return "revoked";
  if (b.held || bit.suspended) return "suspended";
  if (m.expiresAt && new Date(m.expiresAt).getTime() <= Date.now()) return "expired";
  return "active";
}

/**
 * Trạng thái cả một danh sách văn bằng bằng ⌈m/64⌉ lời gọi get_batch_status cho m lô khác nhau (không theo từng văn bằng,
 * không đọc cả dải bit 16 KB của đơn vị cấp; fullnode chỉ thấy các gốc, không biết chỉ số nào được hỏi).
 */
export async function statusesOfRecords(
  rs: ReadonlyArray<{ vcId: string; meta: VaultMeta }>, views: Pick<ChainViews, "getBatchStatus">,
): Promise<Map<string, EffectiveStatus>> {
  const batches = await readBatchStatuses(views, rs.flatMap((r) => (r.meta.merkleRoot ? [r.meta.merkleRoot] : [])));
  return new Map(rs.map((r) => [r.vcId, statusOfMeta(r.meta, batches)] as const));
}

export default function Holder() {
  useTitle("Văn bằng của tôi");
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const [pendingCount, setPendingCount] = useState(0);
  const [picked, setPicked] = useState<string[]>([]);
  // Thuộc tính được tiết lộ theo từng văn bằng đã chọn; mặc định KHÔNG lộ thuộc tính nào.
  const [disclose, setDisclose] = useState<Record<string, string[]>>({});
  const [ttl, setTtl] = useState(3600);
  const [audience, setAudience] = useState("");
  const [qr, setQr] = useState<{ url: string; link: string; expiresAt: string; token: string } | null>(null);
  const [copyMsg, setCopyMsg] = useState("");
  const linkRef = useRef<HTMLInputElement>(null);
  const [err, setErr] = useState("");

  const [sharePage, setSharePage] = useState(0);
  const shares = useQuery({
    queryKey: ["holder", "shares", sharePage],
    queryFn: () => api.get<ShareToken[]>(`/holder/shares?limit=${SHARES_PAGE}&offset=${sharePage * SHARES_PAGE}`),
    enabled: !!wallet,
  });

  // GĐ4: danh sách văn bằng CHỈ đến từ két trên thiết bị. Máy chủ không biết văn bằng nào của ai;
  // văn bằng mới về qua hộp thư mù (syncInbox) rồi mới vào két.
  // Phụ thuộc theo khoá định danh, không theo tham chiếu ví: /auth/me đổi role/did làm ví đổi tham chiếu
  // và hộp thư bị quét lại. Ví mới nhất qua ref để đổi khoá vẫn mở két bằng khoá hiện hành.
  const walletRef = useRef(wallet);
  walletRef.current = wallet;
  const vaultKey = vaultIdentityKey(wallet);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const vault = useMemo(() => (walletRef.current ? openVault(walletRef.current) : null), [vaultKey]);
  const local = useQuery({
    queryKey: ["vault", "holder", wallet?.address],
    queryFn: () => vault!.list("holder"),
    enabled: !!vault, retry: false,
  });
  const records = local.data ?? [];

  // Phân trang trên két cục bộ: chỉ trang đang xem mới được giải mã và hỏi chuỗi.
  const [page, setPage] = useState(0);
  const pages = Math.max(1, Math.ceil(records.length / VAULT_PAGE));
  const curPage = Math.min(page, pages - 1);
  const pageRecords = records.slice(curPage * VAULT_PAGE, (curPage + 1) * VAULT_PAGE);

  // Mỗi bản ghi của trang được giải mã và tự kiểm với hash neo + bằng chứng Merkle.
  const ids = pageRecords.map((r) => r.vcId).join(",");
  const opened = useQuery({
    queryKey: ["holder", "opened", curPage, ids, wallet?.address],
    queryFn: async () => {
      const out = new Map<string, OpenedCredential | { error: string }>();
      await Promise.all(pageRecords.map(async (r) => {
        try { out.set(r.vcId, await openRecord(r, wallet!)); }
        catch (e) { out.set(r.vcId, { error: (e as Error).message }); }
      }));
      return out;
    },
    enabled: !!wallet && pageRecords.length > 0, staleTime: Infinity,
  });
  const plainOf = (id: string) => {
    const o = opened.data?.get(id);
    return o && "plain" in o && o.problems.length === 0 ? o.plain : null;
  };

  // Trạng thái hiệu lực: hỏi chuỗi. Không đọc được ⇒ "Không kiểm được".
  const statuses = useQuery({
    queryKey: ["holder", "status", curPage, ids],
    queryFn: async () => {
      try { return await statusesOfRecords(pageRecords, chainViews()); }
      catch { return new Map<string, EffectiveStatus>(pageRecords.map((r) => [r.vcId, "unknown"] as const)); }
    },
    enabled: pageRecords.length > 0, staleTime: 30_000,
    // Chuỗi không trả lời (429, treo) hay chỉ số chưa ghi nhận ⇒ tự hỏi lại vài lần, giãn cách; không coi là còn hiệu lực.
    refetchInterval: (q) => statusRetryDelay(checkableUnknown(q.state.data), q.state.dataUpdateCount),
  });
  /** Số văn bằng có đủ gốc + chỉ số mà chuỗi chưa cho biết trạng thái. */
  function checkableUnknown(m: Map<string, EffectiveStatus> | undefined): number {
    if (!m) return 0;
    return pageRecords.filter((r) => r.meta.merkleRoot && r.meta.statusIndex != null && m.get(r.vcId) === "unknown").length;
  }
  const statusRetrying = statusRetryDelay(
    checkableUnknown(statuses.data), qc.getQueryState(["holder", "status", curPage, ids])?.dataUpdateCount ?? 0,
  ) !== false;
  const statusOf = (id: string): EffectiveStatus => statuses.data?.get(id) ?? "unknown";

  // ---------- Hộp thư + công tắc giữ hộ ----------
  const [escrow, setEscrowOn] = useState(() => (wallet ? getEscrow(wallet.address) : false));
  useEffect(() => { if (wallet) setEscrowOn(getEscrow(wallet.address)); }, [wallet]);
  const escrowRef = useRef(escrow);
  escrowRef.current = escrow;
  const syncing = useRef(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncMsg, setSyncMsg] = useState<{ tone: "ok" | "warn" | "bad"; text: string } | null>(null);
  const [vaultMsg, setVaultMsg] = useState<{ tone: "bad" | "warn" | "ok"; text: string } | null>(null);
  const lastSync = useRef(0);

  const sync = async () => {
    if (!vault || !wallet || syncing.current) return;
    syncing.current = true;
    lastSync.current = performance.now();
    setSyncBusy(true);
    try {
      // Văn bằng mới vào ngăn CHỜ NHẬN; người học xem trước, kiểm với chuỗi rồi tự nhận hoặc từ chối.
      const r = await syncInbox(wallet, vault, { keep: escrowRef.current, into: "pending" });
      if (r.received > 0) {
        void qc.invalidateQueries({ queryKey: ["vault"] });
        window.dispatchEvent(new Event("vnu-vault"));
      }
      if (r.failed.length) {
        setSyncMsg({
          tone: "warn",
          text: `Có ${r.received} văn bằng mới chờ nhận, ${r.failed.length} mục chưa xử lý được (sẽ thử lại ở lần sau): `
            + r.failed.slice(0, 3).map((f) => f.reason).join("; "),
        });
      } else {
        setSyncMsg({ tone: "ok", text: r.received ? `Có ${r.received} văn bằng mới đang chờ bạn nhận.` : "Hộp thư không có văn bằng mới." });
      }
    } catch (e) {
      setSyncMsg({ tone: "bad", text: `Không kiểm tra được hộp thư: ${(e as Error).message}` });
    } finally {
      syncing.current = false;
      setSyncBusy(false);
    }
  };
  useEffect(() => {
    if (!vault) return;
    void sync();
    // Tab ẩn thì không đồng bộ; tab hiện lại thì đồng bộ, nhưng cách lượt trước ít nhất 60 giây.
    const t = setInterval(() => { if (!document.hidden) void sync(); }, SYNC_EVERY_MS);
    const onVisible = () => { if (!document.hidden && performance.now() - lastSync.current >= 60_000) void sync(); };
    document.addEventListener("visibilitychange", onVisible);
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", onVisible); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vaultKey]);

  const toggleEscrow = async (on: boolean) => {
    if (!wallet || !vault) return;
    setEscrow(wallet.address, on);
    setEscrowOn(on);
    try {
      const r = await reackAll(wallet, vault, on);
      setSyncMsg(r.failed.length
        ? { tone: "warn", text: `Đã cập nhật ${r.acked} văn bằng, ${r.failed.length} chưa cập nhật được: ${r.failed.slice(0, 3).map((f) => f.reason).join("; ")}` }
        : { tone: "ok", text: on
          ? `Máy chủ sẽ giữ hộ bản mã của ${r.acked} văn bằng.`
          : `Máy chủ sẽ xoá bản mã của ${r.acked} văn bằng sau thời hạn lưu tạm; bản trên thiết bị này không đổi.` });
    } catch (e) {
      setSyncMsg({ tone: "bad", text: `Chưa cập nhật được chế độ giữ hộ: ${(e as Error).message}` });
    }
  };

  const downloadVault = async () => {
    if (!vault || !wallet) return;
    try {
      await downloadVaultBackup(vault, wallet.address);
      setVaultMsg({ tone: "ok", text: "Đã tải tệp sao lưu văn bằng. Hãy cất tệp này ở nơi an toàn." });
    } catch (e) {
      setVaultMsg({ tone: "bad", text: `Không tạo được tệp sao lưu: ${(e as Error).message}` });
    }
  };
  const importVault = async (f: File | undefined) => {
    if (!vault || !f) return;
    try {
      let file: VaultBackupFile;
      try {
        file = JSON.parse(await f.text()) as VaultBackupFile;
      } catch {
        throw new Error("Tệp không phải tệp sao lưu két VNU-Trust (không đọc được nội dung).");
      }
      const r = await vault.importBackup(file);
      void qc.invalidateQueries({ queryKey: ["vault"] });
      window.dispatchEvent(new Event("vnu-vault"));
      const why = r.rejected.map((x) => `${x.vcId}: ${x.reason}`).join("; ");
      setVaultMsg({
        tone: r.rejected.length ? "warn" : "ok",
        text: `Đã nhập ${r.imported} văn bằng, từ chối ${r.rejected.length}.${why ? ` Lý do: ${why}` : ""}`,
      });
    } catch (e) {
      setVaultMsg({ tone: "bad", text: `Không nhập được tệp: ${(e as Error).message}` });
    }
  };
  const vaultSection = (
    <Section title="Két văn bằng trên thiết bị"
      description="Bản mã của văn bằng đã kiểm được cất ngay trên máy này, chỉ ví của bạn mở được.">
      <p className="text-sm">
        {local.isError ? "Thiết bị không cho lưu két." : `${local.data?.length ?? 0} văn bằng trong két.`}
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <button type="button" className="btn-secondary" disabled={!vault} onClick={() => { void downloadVault(); }}>
          Tải tệp sao lưu văn bằng
        </button>
        <label className="btn-secondary cursor-pointer">
          Nhập tệp sao lưu
          <input type="file" accept=".vnuvault,application/json" className="sr-only"
            onChange={(e) => { void importVault(e.target.files?.[0]); e.target.value = ""; }} />
        </label>
      </div>
      {vaultMsg && <div className="mt-3" role="status"><Alert tone={vaultMsg.tone}>{vaultMsg.text}</Alert></div>}
    </Section>
  );

  const inboxSection = (
    <Section title="Hộp thư nhận văn bằng"
      description="Máy chủ không biết văn bằng nào của ai. Trình duyệt của bạn tự tìm văn bằng gửi cho ví này và đưa vào danh sách chờ nhận.">
      <label className="flex items-start gap-3">
        <input type="checkbox" className="w-5 h-5 mt-0.5" checked={escrow} disabled={!vault}
          onChange={(e) => { void toggleEscrow(e.target.checked); }} />
        <span>
          <span className="font-semibold">Cho máy chủ giữ hộ bản mã (dự phòng mất máy)</span>
          <span className="block text-sm text-muted max-w-prose">
            Tắt (mặc định): máy chủ xoá bản mã sau thời hạn lưu tạm kể từ khi bạn nhận, nên bản trên thiết bị này
            (và tệp sao lưu) là bản duy nhất. Bật: máy chủ giữ bản mã để bạn nhận lại khi đổi máy.
            Máy chủ chỉ giữ bản mã, không đọc được nội dung.
          </span>
        </span>
      </label>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <button type="button" className="btn-secondary" disabled={!vault || syncBusy} onClick={() => { void sync(); }}>
          {syncBusy ? "Đang kiểm tra hộp thư…" : "Kiểm tra hộp thư ngay"}
        </button>
        <span className="text-sm text-muted">Tự kiểm tra lại mỗi 5 phút khi trang đang mở.</span>
      </div>
      {syncMsg && <div className="mt-3" role="status"><Alert tone={syncMsg.tone}>{syncMsg.text}</Alert></div>}
    </Section>
  );

  const selectedRecords = records.filter((r) => picked.includes(r.vcId));
  // Chưa hiện đủ phần chọn thuộc tính của mọi văn bằng (`ready`) thì chưa cho tạo liên kết.
  const pickedPlains = usePickedPlains(selectedRecords, wallet, MAX_SHARE_VCS);

  // Văn bằng giấu được thuộc tính mà chưa chọn thuộc tính nào: vẫn cho tạo, nhưng người nhận sẽ không thấy nội dung.
  const contentless = selectedRecords.filter((r) => {
    const plain = pickedPlains.plains?.get(r.vcId);
    return plain && isSelective(plain) && !disclose[r.vcId]?.length;
  }).length;

  const share = useMutation({
    mutationFn: async () => {
      if (!wallet) throw new Error("Ví chưa mở");
      if (picked.length > MAX_SHARE_VCS) throw new Error(`Mỗi lần chia sẻ tối đa ${MAX_SHARE_VCS} văn bằng`);
      const selected = selectedRecords;
      const plains = await openPlains(selected, wallet);

      // Khoá công khai của từng đơn vị cấp, để người xác minh tự kiểm chữ ký trong trình duyệt.
      // Không cần tin máy chủ: verify.ts kiểm khoá này phải dẫn ra đúng địa chỉ đơn vị cấp.
      const issuerKeys = await issuerKeysOf(selected.map((r) => r.meta.issuerAddress));
      // Ký ngay trong trình duyệt — khoá riêng không rời khỏi máy. Bằng chứng lấy từ két, không từ máy chủ.
      // "Dành cho" nằm trong proof của bản trình bày (do người học ký) cùng mã dùng một lần; để trống thì liên kết không ghi người nhận.
      const domain = audience.trim();
      const payload: SharePayload = presentationPayload(
        // Két giữ đủ mục; bản chia sẻ chỉ mang thuộc tính đã chọn, và bỏ mục TRƯỚC khi ký bản trình bày.
        wallet, selected.map((r) => ({ vcId: r.vcId, plain: selectDisclosures(plains.get(r.vcId)!, disclose[r.vcId] ?? []), meta: r.meta })), issuerKeys,
        undefined, domain !== "" ? { domain, challenge: newChallenge() } : undefined);
      const vp = payload.vp;
      const proofValue = payload.holderProof;
      const vpHash = sha3_256Hex(vp);
      // Chỉ gửi bản ĐÃ MÃ HOÁ; khoá nằm trong fragment liên kết, máy chủ không nhận.
      const { blob, key } = await sealPresentation(payload);

      const res = await api.post<{ vp: unknown; share: { token: string; expiresAt: string } }>(
        "/holder/presentations",
        {
          vpId: `urn:uuid:${crypto.randomUUID()}`,
          // Giữ null: máy chủ mù, không được biết bên nhận; "dành cho" chỉ nằm trong bản đã mã hoá.
          verifierDid: null,
          blob,
          vpHash,
          proofValue,
          challenge: null,
          ttlSeconds: ttl,
        },
      );
      // Phần đưa ra bản in = đúng phần đã chọn tiết lộ trong liên kết, không lộ thêm.
      const items: PrintItem[] = selected.map((r) => ({
        title: vaultTitle(plains.get(r.vcId)!, r.meta.vcType),
        plain: selectDisclosures(plains.get(r.vcId)!, disclose[r.vcId] ?? []) as Record<string, unknown>,
        status: statusOf(r.vcId),
      }));
      return { ...res, key, items };
    },
    onSuccess: async (res) => {
      // Trình duyệt KHÔNG gửi phần sau dấu # lên máy chủ — khoá giải mã chỉ đi theo liên kết.
      const link = buildShareLink(location.origin, res.share.token, res.key);
      setQr({
        url: await QRCode.toDataURL(link, { width: 320, margin: 1 }), link,
        expiresAt: res.share.expiresAt, token: res.share.token,
      });
      setPrintJob({ link, expiresAt: res.share.expiresAt, items: res.items });
      setCopyMsg("");
      setPicked([]);
      setDisclose({});
      setErr("");
      qc.invalidateQueries({ queryKey: ["holder", "shares"] });
    },
    onError: (e) => setErr((e as Error).message),
  });

  const revoke = useMutation({
    mutationFn: (token: string) => api.del(`/holder/shares/${encodeURIComponent(token)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["holder", "shares"] }),
  });

  if (local.isLoading) return <Spinner label="Đang mở két văn bằng trên thiết bị…" />;
  if (local.isError) {
    return (
      <div className="space-y-6">
        <Alert tone="bad" title="Thiết bị không cho lưu két">
          <p>{local.error instanceof Error ? local.error.message : String(local.error)}</p>
          <p className="mt-2">Văn bằng của bạn chỉ lưu trên thiết bị, nên cần cho phép trình duyệt lưu dữ liệu (không dùng chế độ riêng tư).</p>
          <button type="button" className="btn-secondary mt-3" onClick={() => { void local.refetch(); }}>Thử lại</button>
        </Alert>
        {inboxSection}
      </div>
    );
  }
  // Chỉ trang đang xem có trạng thái từ chuỗi; số "còn hiệu lực" cũng chỉ tính trên trang này.
  const list: Credential[] = pageRecords.map((r) => credentialOfRecord(r, statusOf(r.vcId)));

  const active = list.filter((c) => (c.effective?.status ?? c.status) === "active");

  const openShares = (shares.data ?? []).filter(
    (s) => !s.revoked_at && new Date(s.expires_at).getTime() > Date.now(),
  ).length;

  const side = (
    <section aria-labelledby="share-h" className="sheet p-5 sm:p-6 space-y-4">
      <h2 id="share-h" className="text-lg font-semibold">Chia sẻ</h2>

      {picked.length === 0 ? (
        <p className="text-muted max-w-prose">Chọn một hoặc nhiều văn bằng bên trái để tạo liên kết.</p>
      ) : (
        <div className="space-y-4">
          <div>
            <p>{picked.length} văn bằng đã chọn</p>
            <div className="mt-2 flex flex-wrap gap-2">
              {picked.map((id) => <Rosette key={id} seed={id} size={40} title="Hoa văn đối chiếu" />)}
            </div>
          </div>
          <div className="max-h-[60vh] space-y-4 overflow-y-auto">
          {selectedRecords.map((r) => {
            const plain = pickedPlains.plains?.get(r.vcId);
            return plain && (
              <DisclosurePicker key={r.vcId} vc={plain} title={vaultTitle(plain, r.meta.vcType)} selected={disclose[r.vcId] ?? []}
                onChange={(names) => setDisclose((d) => ({ ...d, [r.vcId]: names }))} />
            );
          })}
          </div>
          {pickedPlains.error && <Alert tone="bad">{pickedPlains.error}</Alert>}
          <div>
            <label className="label" htmlFor="ttl">Thời hạn</label>
            <select id="ttl" className="input" value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
              <option value={900}>15 phút</option>
              <option value={3600}>1 giờ</option>
              <option value={86400}>1 ngày</option>
              <option value={604800}>7 ngày</option>
            </select>
          </div>
          <div>
            <label className="label" htmlFor="audience">Dành cho (DID hoặc tên bên xác minh, tuỳ chọn)</label>
            <input id="audience" className="input" type="text" maxLength={MAX_DOMAIN_LEN} value={audience}
              onChange={(e) => setAudience(e.target.value)} autoComplete="off" />
            <p className="text-muted mt-1">Để trống: liên kết không ghi người nhận.</p>
          </div>
          {picked.length > MAX_SHARE_VCS && (
            <Alert tone="bad">Mỗi lần chia sẻ tối đa {MAX_SHARE_VCS} văn bằng</Alert>
          )}
          {contentless > 0 && (
            <Alert tone="warn">{contentless} văn bằng chưa chọn thuộc tính nào: người nhận chỉ thấy loại văn bằng, đơn vị cấp và hiệu lực, không thấy họ tên.</Alert>
          )}
          <button className="btn-primary" disabled={share.isPending || !pickedPlains.ready || picked.length > MAX_SHARE_VCS} onClick={() => share.mutate()}>
            {share.isPending ? "Đang tạo…" : "Tạo liên kết chia sẻ"}
          </button>
        </div>
      )}

      {err && <Alert tone="bad">{err}</Alert>}

      {qr && (
        <div role="status" aria-live="polite" className="border-t border-rule pt-4 space-y-3">
          <h3 className="text-base font-semibold">Liên kết đã sẵn sàng</h3>
          <img src={qr.url} alt="Mã QR của liên kết chia sẻ" className="border border-rule rounded-sheet" width={220} />
          <p className="text-sm text-muted">
            Hết hạn lúc <strong>{new Date(qr.expiresAt).toLocaleString("vi-VN")}</strong>.
            Người nhận mở liên kết sẽ thấy đúng các hoa văn này khi xác minh.
            Thu hồi hoặc hết hạn thì nội dung bị xoá khỏi máy chủ.
          </p>
          <p className="text-sm text-muted">
            Liên kết chứa khoá giải mã: hãy gửi nguyên vẹn qua kênh tin cậy. Hết hạn hoặc bị thu hồi thì không mở được nữa.
          </p>
          <input ref={linkRef} readOnly className="input hex" value={qr.link} aria-label="Liên kết chia sẻ"
            onFocus={(e) => e.currentTarget.select()} />
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn-secondary" onClick={() => {
              const link = qr.link;
              const manual = () => {
                linkRef.current?.focus();
                linkRef.current?.select();
                setCopyMsg("Không sao chép tự động được — hãy nhấn Ctrl+C / giữ để sao chép");
              };
              if (!navigator.clipboard?.writeText) { manual(); return; }
              navigator.clipboard.writeText(link).then(() => setCopyMsg("Đã sao chép"), manual);
            }}>
              Sao chép liên kết
            </button>
            <a className="btn-secondary" href={qr.url} download={shareQrFileName(qr.token)}>Tải mã QR</a>
            <Link className="btn-secondary" to="/holder/print">In văn bằng</Link>
          </div>
          <p aria-live="polite" className="text-sm text-muted">{copyMsg}</p>
        </div>
      )}
    </section>
  );

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">Văn bằng của tôi</h1>
        <p className="text-muted mt-2 max-w-prose">
          {records.length} văn bằng trên thiết bị này
          {records.length > 0 && `, ${active.length} còn hiệu lực trong trang đang xem`}.
        </p>
        <p className="mt-2"><Link className="link" to={REQUEST_PATH}>Trả lời yêu cầu xác minh</Link></p>
      </header>

      {wallet && vault && <PendingCredentials wallet={wallet} vault={vault} onCount={setPendingCount} />}

      {list.length > 0 && (
        <Ledger items={[
          { label: "Còn hiệu lực (trang này)", value: active.length },
          { label: "Tổng văn bằng", value: records.length },
          ...(shares.data ? [{ label: "Liên kết đang mở (trang này)", value: openShares }] : []),
        ]} />
      )}

      {records.length === 0 ? (
        pendingCount > 0 ? (
          <p className="text-sm text-muted">Két chưa có văn bằng. Bấm Nhận vào két ở mục chờ nhận phía trên.</p>
        ) : <Empty title="Chưa có văn bằng nào trên thiết bị này"
          hint="Khi đơn vị đào tạo cấp văn bằng cho DID của bạn, văn bằng về qua hộp thư, nằm ở mục chờ nhận để bạn xem và nhận vào đây. Đổi máy thì nhập tệp sao lưu ở phần Két bên dưới."
          action={<Link to="/account" className="btn-secondary">Xem DID của tôi</Link>} />
      ) : (
        <SplitPane side={side}>
          <div className="space-y-5">
            {list.map((c) => {
              const st = c.effective?.status ?? c.status;
              const o = opened.data?.get(c.vc_id);
              // Chỉ trình bày được văn bằng đang hiệu lực, đã giải mã và khớp bản neo.
              const selectable = st === "active" && plainOf(c.vc_id) !== null;
              const isPicked = picked.includes(c.vc_id);
              return (
                <article key={c.vc_id}
                  className={`sheet p-5 ${isPicked ? "border-primary ring-1 ring-primary" : ""}`}>
                  <div className="grid grid-cols-[auto_minmax(0,1fr)_72px] gap-4">
                    <div className="pt-1">
                      <label>
                        <input type="checkbox" className="w-5 h-5" disabled={!selectable} checked={isPicked}
                          onChange={(e) => {
                            const on = e.target.checked;
                            setPicked((p) => (on ? [...p, c.vc_id] : p.filter((x) => x !== c.vc_id)));
                            if (!on) setDisclose(({ [c.vc_id]: _gone, ...rest }) => rest);
                          }} />
                        <span className="sr-only">
                          {selectable ? "Chọn để chia sẻ" : "Chưa chia sẻ được khi văn bằng chưa còn hiệu lực"}
                        </span>
                      </label>
                    </div>

                    <div className="min-w-0 space-y-2">
                      <h3 className="text-base font-semibold">
                        {vaultTitle(plainOf(c.vc_id), c.vc_type)}
                      </h3>
                      <p className="text-sm text-muted break-words">
                        Đơn vị cấp <Mono value={c.issuer_did} />
                      </p>
                      <p className="text-sm text-muted">
                        Cấp ngày {new Date(c.issued_at).toLocaleDateString("vi-VN")}
                        {c.expires_at && `, hết hạn ngày ${new Date(c.expires_at).toLocaleDateString("vi-VN")}`}
                      </p>
                      <div><StatusBadge status={st} /></div>
                      {st === "unknown" && (
                        <p className="text-sm text-muted">
                          {statuses.isFetching && !statuses.data
                            ? "Đang kiểm tra trạng thái trên chuỗi…"
                            : !c.merkle_root || c.status_index == null
                              ? "Bản ghi thiếu gốc Merkle hoặc chỉ số trạng thái nên không kiểm được trên chuỗi (không phải là còn hiệu lực)."
                              : statuses.isFetching
                                ? "Đang hỏi lại chuỗi…"
                                : statusRetrying
                                  ? `Nút chuỗi chưa trả lời (không phải là còn hiệu lực). Tự hỏi lại sau ít giây (tối đa ${STATUS_RETRY_MS.length} lần).`
                                  : "Nút chuỗi không trả lời lúc này (không phải là còn hiệu lực)."}
                          {!statuses.isFetching && c.merkle_root && c.status_index != null && (
                            <> <button type="button" className="link" onClick={() => { resetChainBreaker(); void statuses.refetch(); }}>Kiểm lại trạng thái</button></>
                          )}
                        </p>
                      )}
                      {!selectable && st !== "unknown" && (
                        <p className="text-sm text-muted">Chưa chia sẻ được khi văn bằng chưa còn hiệu lực</p>
                      )}
                    </div>

                    <div className="shrink-0">
                      <Rosette seed={c.vc_id} size={72} title="Hoa văn đối chiếu" />
                    </div>
                  </div>

                  {o && "error" in o && (
                    <div className="mt-4"><Alert tone="warn" title="Chưa giải mã được">{o.error}</Alert></div>
                  )}
                  {o && "problems" in o && o.problems.length > 0 && (
                    <div className="mt-4"><Alert tone="bad" title="Văn bằng lỗi, nội dung không khớp bản neo">
                      {o.problems.join("; ")}. Hãy liên hệ đơn vị cấp bằng.
                    </Alert></div>
                  )}

                  <details className="mt-4 border-t border-rule pt-3">
                    <summary className="cursor-pointer text-sm font-semibold">Chi tiết kỹ thuật</summary>
                    <dl className="mt-3 space-y-2 text-sm">
                      <div className="flex flex-wrap gap-x-3 gap-y-1">
                        <dt className="label shrink-0">Chỉ số trạng thái</dt>
                        <dd className="min-w-0 hex">{c.status_index ?? "không có"}</dd>
                      </div>
                      <div className="flex flex-wrap gap-x-3 gap-y-1">
                        <dt className="label shrink-0">Gốc Merkle</dt>
                        <dd className="min-w-0">{c.merkle_root ? <Mono value={c.merkle_root} /> : "không có"}</dd>
                      </div>
                      <div className="flex flex-wrap gap-x-3 gap-y-1">
                        <dt className="label shrink-0">Giao dịch neo gốc</dt>
                        <dd className="min-w-0">
                          {c.anchor_tx_hash
                            ? <a className="link hex break-all" href={explorerTxUrl(c.anchor_tx_hash)} target="_blank" rel="noreferrer">{c.anchor_tx_hash}</a>
                            : "không có"}
                        </dd>
                      </div>
                    </dl>
                  </details>
                </article>
              );
            })}

            <Pager page={curPage} pages={pages} hasNext={curPage < pages - 1} onPage={setPage} />

            <Section title="Liên kết đã chia sẻ" description="Bạn có thể thu hồi liên kết bất cứ lúc nào.">
              {shares.data?.length ? (
                <div className="overflow-x-auto">
                  <table className="table">
                    <thead>
                      <tr><th>Mã</th><th>Hết hạn</th><th>Lượt xem</th><th>Trạng thái</th><th></th></tr>
                    </thead>
                    <tbody>
                      {shares.data.map((s) => {
                        const expired = new Date(s.expires_at).getTime() <= Date.now();
                        return (
                          <tr key={s.token}>
                            <td><Mono value={s.token} /></td>
                            <td>{new Date(s.expires_at).toLocaleString("vi-VN")}</td>
                            <td className="tabular-nums">{s.view_count}</td>
                            <td>{s.revoked_at ? <Badge tone="bad">Đã thu hồi</Badge>
                              : expired ? <Badge tone="muted">Hết hạn</Badge> : <Badge tone="ok">Đang hoạt động</Badge>}</td>
                            <td className="text-right">
                              {!s.revoked_at && !expired && (
                                <button className="btn-quiet text-son" onClick={() => revoke.mutate(s.token)}>
                                  Thu hồi liên kết
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty title="Chưa chia sẻ lần nào" hint="Chọn văn bằng ở trên để tạo liên kết." />
              )}
              <Pager page={sharePage} hasNext={(shares.data?.length ?? 0) >= SHARES_PAGE} onPage={setSharePage} />
            </Section>
          </div>
        </SplitPane>
      )}

      {inboxSection}
      {vaultSection}
    </div>
  );
}
