import { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type BatchPage, type Credential } from "../../lib/api";
import BatchTable from "../../components/BatchTable";
import Pager from "../../components/Pager";
import RootHoldNote from "../../components/RootHoldNote";
import CouncilNote from "../../components/CouncilNote";
import { useAuthorityRoot, useChainTx } from "../../hooks/useChain";
import { ENTRY, VIEW, view, hashArg, u64Arg, reasonBody, reasonLabel, explorerTxUrl } from "../../lib/chain";
import { Section, Alert, Mono, Field, Row, StatusBadge, Badge } from "../../components/ui";
import ReasonSelect from "../../components/ReasonSelect";
import TxProgress, { SignSheet } from "../../components/ChainTx";
import Rosette from "../../components/Rosette";
import ReviewPanel from "../../components/ReviewPanel";

/** Số lô mỗi trang (máy chủ chặn limit > 20). */
const LOT_PAGE = 10;

/** Admin: các lô của một đơn vị cấp, kèm lối tắt sang thao tác cả lô và bảng xem xét. */
function IssuerLots({ onOperate, onReview }: {
  onOperate: (sampleVcId: string) => void;
  onReview: (address: string, root: string) => void;
}) {
  const [address, setAddress] = useState("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const [openRoot, setOpenRoot] = useState<string | null>(null);
  const valid = /^0x[0-9a-fA-F]{64}$/.test(address.trim());
  const q = useQuery({
    queryKey: ["admin", "issuer-batches", query, page],
    queryFn: () => api.get<BatchPage>(`/admin/issuers/${query}/batches?limit=${LOT_PAGE}&offset=${page * LOT_PAGE}`),
    enabled: !!query,
  });
  return (
    <Section title="Các lô của một đơn vị" description="Mỗi lô là một gốc Merkle đã neo; số trạng thái đọc từ chuỗi, chưa gồm trạng thái tạm giữ cả lô (hiện khi mở lô).">
      <form className="flex flex-col sm:flex-row gap-3 sm:items-end"
        onSubmit={(e) => { e.preventDefault(); setQuery(address.trim().toLowerCase()); setPage(0); }}>
        <div className="flex-1">
          <Field label="Địa chỉ đơn vị cấp bằng" value={address} onChange={setAddress} mono required placeholder="0x…" />
        </div>
        <button className="btn-secondary sm:w-44" type="submit" disabled={!valid}>Xem các lô</button>
      </form>
      {q.isLoading && <p className="mt-4 text-sm text-muted">Đang tải…</p>}
      {q.error && <div className="mt-4"><Alert tone="bad" title="Không đọc được các lô">{(q.error as Error).message}</Alert></div>}
      {q.data && q.data.items.length === 0 && <p className="mt-4 text-sm text-muted">Đơn vị này chưa có lô văn bằng nào.</p>}
      {q.data && q.data.items.length > 0 && (
        <div className="mt-4">
          <BatchTable items={q.data.items}
            actions={(b) => (
              <>
                {/* sampleVcId null = lô chưa tải mục nào: chưa có văn bằng mẫu để tra, nên chưa thao tác cả lô được. */}
                <button type="button" className="btn-quiet" disabled={b.sampleVcId == null}
                  title={b.sampleVcId == null ? "Lô chưa có văn bằng nào được tải lên" : undefined}
                  onClick={() => { if (b.sampleVcId == null) return; setOpenRoot(b.merkleRoot); onOperate(b.sampleVcId); }}>Thao tác cả lô</button>
                <button type="button" className="btn-quiet" onClick={() => { setOpenRoot(b.merkleRoot); onReview(query, b.merkleRoot); }}>Mở trong bảng xem xét</button>
              </>
            )}
            // Trạng thái tạm giữ chỉ đọc cho lô vừa mở/thao tác (1 lời gọi chuỗi), không đọc cho cả trang.
            below={(b) => (openRoot === b.merkleRoot ? <RootHoldNote root={b.merkleRoot} /> : null)} />
          <Pager page={page} pages={Math.max(1, Math.ceil(q.data.total / LOT_PAGE))}
            hasNext={(page + 1) * LOT_PAGE < q.data.total} onPage={setPage} />
        </div>
      )}
    </Section>
  );
}

/**
 * Cưỡng chế đổi trạng thái văn bằng — dùng khi có gian lận hoặc quyết định hành chính.
 *
 * Phải tra văn bằng ra trước khi thao tác, vì hàm trên chuỗi
 * (`status_list::revoke` / `suspend` / `reinstate`) nhận **địa chỉ đơn vị cấp** và
 * **chỉ số bit u64** chứ không nhận chuỗi `urn:uuid:…`. Giao diện tự đọc hai giá trị đó
 * từ bản ghi; bắt người dùng gõ tay thì gõ nhầm một chữ số là thu hồi nhầm bằng người khác.
 */
export default function CredentialsTab() {
  const qc = useQueryClient();
  const tx = useChainTx();
  const authRoot = useAuthorityRoot();
  // v3: thu hồi văn bằng của đơn vị khác và thu hồi cả lô là việc của Hội đồng (root = multisig, không ký ở đây).
  // `callerIsRoot` chỉ đúng khi root còn là ví đơn (chưa chuyển cho hội đồng); khi đó ký trực tiếp như cũ.
  // Quản trị viên chỉ tạm ngưng / kích hoạt lại; cả lô thì tạm ngưng gốc (root_hold).
  const callerIsRoot = authRoot.data?.callerIsRoot ?? false;
  const [vcId, setVcId] = useState("");
  // Mã lý do (REASON_CODES); chưa chọn thì các nút ký tắt.
  const [reason, setReason] = useState<number | null>(null);
  const [vc, setVc] = useState<Credential | null>(null);
  const [err, setErr] = useState("");
  const [confirmRoot, setConfirmRoot] = useState("");

  // `refresh` = tra lại sau một hành động: dùng mã của văn bằng đang thao tác, không xoá kết quả giao dịch và ô xác nhận gốc.
  const find = useMutation({
    mutationFn: (v?: { refresh?: boolean; id?: string }) =>
      api.get<Credential>(`/admin/credentials/${encodeURIComponent((v?.id ?? vcId).trim())}`),
    onSuccess: (d, v) => {
      setVc(d);
      setErr("");
      if (!v?.refresh) { tx.reset(); setConfirmRoot(""); }
    },
    onError: (e, v) => {
      setErr((e as Error).message);
      if (!v?.refresh) setVc(null);
    },
  });

  const statusIndex = vc?.status_index ?? null;
  // Chỉ số BẮT ĐẦU TỪ 0 — kiểm `!== null`, không kiểm truthy.
  const canSign = statusIndex !== null;
  const reasonErr = reason === null;
  // M-2: nút bám trạng thái HIỆU LỰC (đọc từ chuỗi); backend cũ không có `effective` thì dùng `status`.
  const st = vc ? (vc.effective?.status ?? vc.status) : null;
  const unknown = st === "unknown";

  // v3: một văn bằng = hàm `_one`; hợp đồng phân quyền theo người ký (quản trị viên không thu hồi được: revoke_one
  // chỉ đơn vị đã cấp / cấp trên / root).
  const FN = { revoke: ENTRY.revokeOne, suspend: ENTRY.suspendOne, reinstate: ENTRY.reinstateOne };
  const OK_TITLE = {
    revoke: "Đã thu hồi văn bằng",
    suspend: "Đã tạm ngưng văn bằng",
    reinstate: "Đã kích hoạt lại văn bằng",
    batch: "Đã thu hồi cả lô văn bằng",
    hold: "Đã tạm ngưng cả lô",
    unhold: "Đã mở lại lô",
  };
  const [lastKind, setLastKind] = useState<keyof typeof FN | "batch" | "hold" | "unhold">("revoke");
  const act = (kind: keyof typeof FN) => {
    if (!vc || !canSign || reason === null) return;
    const code = reason;
    setLastKind(kind);
    // Danh sách trạng thái là của đơn vị ĐÃ CẤP văn bằng (không phải của admin ký).
    const idx = u64Arg(statusIndex!);
    void tx.runDetailed({
      fn: FN[kind], args: [vc.issuer_address, idx, code],
      index: async (out) => {
        const r = await api.post(
          `/admin/credentials/${encodeURIComponent(vc.vc_id)}/${kind}`,
          { ...reasonBody(code), txHash: out.hash },
        );
        setReason(null);
        find.mutate({ refresh: true, id: vc.vc_id });
        qc.invalidateQueries({ queryKey: ["admin"] });
        return r;
      },
    });
  };

  // Thu hồi cả lô (admin_revoke_root): dùng khi lộ khoá đơn vị cấp. Không hoàn tác được.
  const root = vc?.merkle_root ?? null;
  const rootKey = root ? root.replace(/^0x/i, "").slice(0, 8).toLowerCase() : "";
  const rootConfirmed = !!root && confirmRoot.trim().replace(/^0x/i, "").toLowerCase() === rootKey;
  // Trạng thái lô do backend đọc từ chuỗi; `revoked === null` là không đọc được, không phải chưa thu hồi.
  const batch = vc?.batch ?? null;
  const rootDone = batch?.revoked === true;
  const rootUnknown = !batch || batch.revoked === null;
  const [batchBusy, setBatchBusy] = useState(false);

  // Thu hồi gốc = MỘT giao dịch: hợp đồng tự lật bit thu hồi của mọi chỉ số trong lô (kể cả bit đang tạm ngưng).
  const revokeBatch = async () => {
    if (!vc || !root || !callerIsRoot || reason === null || !rootConfirmed || batchBusy) return;
    const code = reason;
    setBatchBusy(true);
    try {
      setLastKind("batch");
      await tx.runDetailed({
        fn: ENTRY.revokeRoot, args: [hashArg(root), code],
        index: async (out) => {
          const r = await api.post<{ root: string; revoked: boolean; count?: number }>(
            `/admin/batches/${encodeURIComponent(root)}/revoke`,
            { ...reasonBody(code), txHash: out.hash },
          );
          setReason(null);
          setConfirmRoot("");
          find.mutate({ refresh: true, id: vc.vc_id }); // tra lại để `batch` cập nhật
          qc.invalidateQueries({ queryKey: ["admin"] });
          return r;
        },
      });
    } finally {
      setBatchBusy(false);
    }
  };

  // Tạm ngưng CẢ lô = root_hold::suspend_root, MỘT giao dịch bất kể lô lớn cỡ nào (không lặp theo chỉ số). Không có tuyến
  // dịch vụ: trạng thái hiệu lực của từng văn bằng đọc từ chuỗi. Tạm giữ cả gốc: đọc thẳng từ chuỗi.
  const hold = useQuery({
    queryKey: ["admin", "root-hold", root],
    enabled: !!root,
    retry: false,
    queryFn: async () => {
      const r = await view<unknown[]>(VIEW.isRootSuspended, [hashArg(root!)]);
      if (!Array.isArray(r) || typeof r[0] !== "boolean") throw new Error("Chuỗi trả về dữ liệu không đúng dạng");
      return { held: r[0], by: String(r[1]), at: Number(r[2]), code: Number(r[3]) };
    },
  });
  const holdInfo = hold.data ?? null;

  const holdRoot = async (suspend: boolean) => {
    if (!root || batchBusy || (suspend && reason === null)) return;
    setBatchBusy(true);
    try {
      setLastKind(suspend ? "hold" : "unhold");
      await tx.run({
        fn: suspend ? ENTRY.suspendRoot : ENTRY.reinstateRoot,
        args: suspend ? [hashArg(root), reason!] : [hashArg(root)],
        index: async () => {
          setReason(null);
          qc.invalidateQueries({ queryKey: ["admin"] });
          return true;
        },
      });
    } finally {
      setBatchBusy(false);
    }
  };

  // F5: lối tắt từ bảng lô sang khối "Tra văn bằng" và bảng xem xét.
  const lookupRef = useRef<HTMLDivElement>(null);
  const reviewRef = useRef<HTMLDivElement>(null);
  const [preset, setPreset] = useState<{ address: string; merkleRoot: string; n: number } | null>(null);
  const operateLot = (sampleVcId: string) => {
    setVcId(sampleVcId);
    find.mutate({ id: sampleVcId });
    lookupRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  const reviewLot = (address: string, merkleRoot: string) => {
    setPreset({ address, merkleRoot, n: Date.now() });
    reviewRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  return (
    <div className="space-y-6">
      <div ref={reviewRef}><ReviewPanel mode="admin" preset={preset} /></div>
      <IssuerLots onOperate={operateLot} onReview={reviewLot} />
      <div ref={lookupRef}>
      <Section title="Tra văn bằng" description="Nhập mã văn bằng để xem trạng thái và thao tác.">
        <form className="flex flex-col sm:flex-row gap-3 sm:items-end"
          onSubmit={(e) => { e.preventDefault(); find.mutate({}); }}>
          <div className="flex-1">
            <Field label="Mã văn bằng" value={vcId} onChange={setVcId} mono required
              placeholder="urn:uuid:…" />
          </div>
          <button className="btn-secondary sm:w-40" type="submit" disabled={find.isPending}>
            {find.isPending ? "Đang tra…" : "Tra văn bằng"}
          </button>
        </form>
        {err && <div className="mt-4" role="status" aria-live="polite"><Alert tone="bad" title="Không tìm thấy">{err}</Alert></div>}

        {vc && (
          <>
          <div className="sheet p-5 sm:p-6 mt-5" role="status" aria-live="polite">
            <div className="flex flex-wrap items-center gap-4 mb-4">
              <Rosette seed={vc.vc_id} size={64} />
              <div className="min-w-0 space-y-1">
                <h3 className="text-base font-semibold">Văn bằng</h3>
                <Mono value={vc.vc_id} />
                <div><StatusBadge status={st ?? vc.status} /></div>
              </div>
            </div>
            <dl className="grid sm:grid-cols-2 gap-x-6 gap-y-3">
              <Row label="Chỉ số trạng thái">
                {canSign
                  ? <span className="hex">{statusIndex}</span>
                  : "Không có"}
              </Row>
              <Row label="Đơn vị cấp"><Mono value={vc.issuer_did} /></Row>
              <Row label="Ngày cấp">{new Date(vc.issued_at).toLocaleString("vi-VN")}</Row>
              <Row label="Hạn dùng">
                {vc.expires_at ? new Date(vc.expires_at).toLocaleString("vi-VN") : "Vĩnh viễn"}
              </Row>
              <Row label="Gốc Merkle">{vc.merkle_root ? <Mono value={vc.merkle_root} /> : "Không có"}</Row>
              <Row label="Giao dịch neo gốc">
                {vc.anchor_tx_hash
                  ? <a className="link hex break-all" href={explorerTxUrl(vc.anchor_tx_hash)} target="_blank" rel="noreferrer">{vc.anchor_tx_hash}</a>
                  : "Không có"}
              </Row>
              {vc.replaces_vc_id && <Row label="Thay cho văn bằng"><Mono value={vc.replaces_vc_id} /></Row>}
              {vc.replaced_by_vc_id && <Row label="Đã được thay bằng"><Mono value={vc.replaced_by_vc_id} /></Row>}
            </dl>

            {unknown && (
              <div className="mt-4">
                <Alert tone="warn" title="Không đọc được trạng thái trên chuỗi">
                  Không đọc được danh sách trạng thái trên chuỗi lúc này, nên trạng thái hiển thị là không rõ chứ
                  không phải còn hiệu lực. Các nút thu hồi, tạm ngưng, kích hoạt lại bị vô hiệu cho đến khi đọc lại
                  được — bấm "Tra văn bằng" để thử lại.
                </Alert>
              </div>
            )}
            {!canSign && (
              <div className="mt-4">
                <Alert tone="warn" title="Không thao tác được trên chuỗi">
                  Văn bằng này không có chỉ số trạng thái (thuộc gói hợp đồng cũ), nên không thao tác
                  trên chuỗi được.
                </Alert>
              </div>
            )}
          </div>

          <SignSheet tx={tx} className="mt-4">
            <div className="space-y-4">
              <ReasonSelect label="Lý do (bắt buộc, ghi mã lên chuỗi và vào nhật ký kiểm toán)" value={reason} onChange={setReason} />
              <div className="flex flex-wrap gap-3">
                {callerIsRoot && (
                  <button className="btn-danger" type="button"
                    disabled={!canSign || !!reasonErr || tx.busy || unknown || st === "revoked"}
                    onClick={() => act("revoke")}>Ký và thu hồi</button>
                )}
                <button className="btn-secondary" type="button"
                  disabled={!canSign || !!reasonErr || tx.busy || st !== "active"}
                  onClick={() => act("suspend")}>Ký và tạm ngưng</button>
                <button className="btn-primary" type="button"
                  disabled={!canSign || !!reasonErr || tx.busy || st !== "suspended"}
                  onClick={() => act("reinstate")}>Ký và kích hoạt lại</button>
              </div>
              <p className="text-sm text-muted max-w-prose">
                Tạm ngưng chỉ áp dụng cho văn bằng đang hiệu lực; quản trị viên kích hoạt lại được.
              </p>
              {!callerIsRoot && (
                <CouncilNote>
                  Quản trị viên không thu hồi được văn bằng của đơn vị khác. Thu hồi là vĩnh viễn: sổ đăng ký
                  không cho đổi trạng thái của văn bằng đã thu hồi, kể cả văn bằng đã hết hạn.
                </CouncilNote>
              )}
              {root && (
                <div className="border-t border-rule pt-4 space-y-3">
                  <h4 className="text-base font-semibold">Cả lô văn bằng</h4>
                  <Row label="Gốc Merkle"><Mono value={root} /></Row>
                  <p className="text-sm text-muted max-w-prose">
                    {batch
                      ? `Lô này có ${batch.count} văn bằng.`
                      : "Áp dụng cho toàn bộ văn bằng neo cùng gốc này."}
                  </p>
                  {rootDone ? (
                    <Alert tone="warn" title="Gốc này đã bị thu hồi">
                      {batch?.revokedAt
                        ? `Gốc này đã bị thu hồi lúc ${new Date(batch.revokedAt * 1000).toLocaleString("vi-VN")}. `
                        : "Gốc này đã bị thu hồi. "}
                      Mọi văn bằng neo cùng gốc này đều báo đã thu hồi.
                    </Alert>
                  ) : (
                    <>
                      <div className="space-y-2">
                        <h4 className="text-base font-semibold">Tạm ngưng cả lô</h4>
                        {hold.isLoading && <p className="text-sm text-muted">Đang đọc trạng thái gốc trên chuỗi…</p>}
                        {hold.isError && (
                          <Alert tone="warn" title="Không đọc được trạng thái gốc">
                            Chuỗi không trả lời lúc này, nên chưa biết gốc có đang bị tạm ngưng hay không. Bấm "Tra văn bằng" để thử lại.
                          </Alert>
                        )}
                        {holdInfo && (
                          <>
                            <p className="text-sm">
                              {holdInfo.held
                                ? <Badge tone="warn">Đang tạm ngưng</Badge>
                                : <Badge tone="ok">Không bị tạm ngưng</Badge>}
                              {holdInfo.held && (
                                <span className="ml-2 text-muted">
                                  từ {new Date(holdInfo.at * 1000).toLocaleString("vi-VN")}, lý do: {reasonLabel(holdInfo.code)}
                                </span>
                              )}
                            </p>
                            {holdInfo.held ? (
                              <button className="btn-primary" type="button" disabled={tx.busy || batchBusy}
                                onClick={() => void holdRoot(false)}>Ký và mở lại lô</button>
                            ) : (
                              <button className="btn-secondary" type="button" disabled={tx.busy || batchBusy || reasonErr}
                                onClick={() => void holdRoot(true)}>Ký và tạm ngưng cả lô</button>
                            )}
                            <p className="text-sm text-muted max-w-prose">
                              Một giao dịch làm mọi văn bằng trong lô báo đang tạm ngưng, gỡ được bằng "Mở lại lô" (khác thu hồi cả lô).
                              Quản trị viên làm được.
                            </p>
                          </>
                        )}
                      </div>
                      <div className="space-y-2 border-t border-rule pt-3">
                        <h4 className="text-base font-semibold">Thu hồi cả lô</h4>
                        {callerIsRoot ? (
                          <>
                            {rootUnknown && (
                              <Alert tone="warn" title="Không đọc được trạng thái lô">
                                Không đọc được trạng thái lô trên chuỗi lúc này, nên chưa thể thu hồi cả lô. Bấm
                                "Tra văn bằng" để thử lại.
                              </Alert>
                            )}
                            <Alert tone="bad" title="Không hoàn tác được">
                              Dùng khi khoá đơn vị cấp bị lộ. Mọi văn bằng trong lô, kể cả văn bằng thật, sẽ báo đã
                              thu hồi vĩnh viễn; muốn dùng lại phải cấp lại. Mã lý do ở ô phía trên cũng được ghi
                              lên chuỗi.
                            </Alert>
                            <Field label={`Gõ lại 8 ký tự đầu của gốc (${rootKey}) để xác nhận`} value={confirmRoot}
                              onChange={setConfirmRoot} mono placeholder={rootKey} />
                            <button className="btn-danger" type="button"
                              disabled={tx.busy || batchBusy || reasonErr || !rootConfirmed || rootUnknown}
                              onClick={() => void revokeBatch()}>Ký và thu hồi cả lô</button>
                          </>
                        ) : (
                          <CouncilNote>
                            Thu hồi cả lô là vĩnh viễn (dùng khi khoá đơn vị cấp bị lộ).
                          </CouncilNote>
                        )}
                      </div>
                    </>
                  )}
                </div>
              )}
              <TxProgress tx={tx} okTitle={OK_TITLE[lastKind]} />
            </div>
          </SignSheet>
          </>
        )}
      </Section>
      </div>
    </div>
  );
}
