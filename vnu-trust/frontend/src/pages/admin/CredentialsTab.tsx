import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, type Credential } from "../../lib/api";
import { useChainTx } from "../../hooks/useChain";
import { ENTRY, bytesArg, hashArg, u64Arg, reasonProblem, reasonBytes, REASON_MAX_BYTES, explorerTxUrl } from "../../lib/chain";
import { Section, Alert, Mono, Field, Row, StatusBadge } from "../../components/ui";
import TxProgress, { SignSheet } from "../../components/ChainTx";
import Rosette from "../../components/Rosette";
import ReviewPanel from "../../components/ReviewPanel";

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
  const [vcId, setVcId] = useState("");
  const [reason, setReason] = useState("");
  const [vc, setVc] = useState<Credential | null>(null);
  const [err, setErr] = useState("");
  const [confirmRoot, setConfirmRoot] = useState("");

  const find = useMutation({
    mutationFn: () => api.get<Credential>(`/admin/credentials/${encodeURIComponent(vcId.trim())}`),
    onSuccess: (d) => { setVc(d); setErr(""); tx.reset(); setConfirmRoot(""); },
    onError: (e) => { setErr((e as Error).message); setVc(null); },
  });

  const statusIndex = vc?.status_index ?? null;
  // Chỉ số BẮT ĐẦU TỪ 0 — kiểm `!== null`, không kiểm truthy.
  const canSign = statusIndex !== null;
  const reasonErr = reasonProblem(reason);
  // M-2: nút bám trạng thái HIỆU LỰC (đọc từ chuỗi); backend cũ không có `effective` thì dùng `status`.
  const st = vc ? (vc.effective?.status ?? vc.status) : null;
  const unknown = st === "unknown";

  // Gói v2: admin dùng cùng ba hàm status_list với đơn vị cấp; hợp đồng phân quyền theo người ký.
  const FN = { revoke: ENTRY.statusRevoke, suspend: ENTRY.statusSuspend, reinstate: ENTRY.statusReinstate };
  const OK_TITLE = {
    revoke: "Đã thu hồi văn bằng",
    suspend: "Đã tạm ngưng văn bằng",
    reinstate: "Đã kích hoạt lại văn bằng",
    batch: "Đã thu hồi cả lô văn bằng",
  };
  const [lastKind, setLastKind] = useState<keyof typeof FN | "batch">("revoke");
  const act = (kind: keyof typeof FN) => {
    if (!vc || !canSign || reasonErr) return;
    setLastKind(kind);
    void tx.run({
      fn: FN[kind],
      // Danh sách trạng thái là của đơn vị ĐÃ CẤP văn bằng (không phải của admin ký).
      args: [vc.issuer_address, [u64Arg(statusIndex!)], bytesArg(reason.trim())],
      index: async (out) => {
        const r = await api.post(
          `/admin/credentials/${encodeURIComponent(vc.vc_id)}/${kind}`,
          { reason: reason.trim(), txHash: out.hash },
        );
        setReason("");
        find.mutate();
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
  const revokeBatch = () => {
    if (!vc || !root || reasonErr || !rootConfirmed || reason.trim().length < 2) return;
    setLastKind("batch");
    void tx.run({
      fn: ENTRY.adminRevokeRoot,
      args: [hashArg(root), bytesArg(reason.trim())],
      index: async (out) => {
        const r = await api.post<{ root: string; revoked: boolean; count?: number }>(
          `/admin/batches/${encodeURIComponent(root)}/revoke`,
          { reason: reason.trim(), txHash: out.hash },
        );
        setReason("");
        setConfirmRoot("");
        find.mutate(); // tra lại để `batch` cập nhật
        qc.invalidateQueries({ queryKey: ["admin"] });
        return r;
      },
    });
  };

  return (
    <div className="space-y-6">
      <ReviewPanel mode="admin" />
      <Section title="Tra văn bằng" description="Nhập mã văn bằng để xem trạng thái và thao tác.">
        <form className="flex flex-col sm:flex-row gap-3 sm:items-end"
          onSubmit={(e) => { e.preventDefault(); find.mutate(); }}>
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
              <Field label="Lý do (bắt buộc, ghi lên chuỗi và vào nhật ký kiểm toán, tối đa 64 byte)" value={reason}
                onChange={setReason} placeholder="Phát hiện sai sót hồ sơ"
                hint={`${reasonBytes(reason)} / ${REASON_MAX_BYTES} byte`} />
              {reasonErr && reason.trim().length >= 2 && <Alert tone="warn" title="Lý do quá dài">{reasonErr}</Alert>}
              <div className="flex flex-wrap gap-3">
                <button className="btn-danger" type="button"
                  disabled={!canSign || !!reasonErr || tx.busy || unknown || st === "revoked"}
                  onClick={() => act("revoke")}>Ký và thu hồi</button>
                <button className="btn-secondary" type="button"
                  disabled={!canSign || !!reasonErr || tx.busy || st !== "active"}
                  onClick={() => act("suspend")}>Ký và tạm ngưng</button>
                <button className="btn-primary" type="button"
                  disabled={!canSign || !!reasonErr || tx.busy || st !== "suspended"}
                  onClick={() => act("reinstate")}>Ký và kích hoạt lại</button>
              </div>
              <p className="text-sm text-muted max-w-prose">
                Thu hồi là vĩnh viễn: sổ đăng ký không cho đổi trạng thái của văn bằng đã thu hồi.
                Tạm ngưng chỉ áp dụng cho văn bằng đang hiệu lực, và chỉ quản trị viên kích hoạt lại
                được. Văn bằng đã hết hạn chỉ còn thu hồi được.
              </p>
              {root && (
                <div className="border-t border-rule pt-4 space-y-3">
                  <h4 className="text-base font-semibold">Thu hồi cả lô</h4>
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
                      {rootUnknown && (
                        <Alert tone="warn" title="Không đọc được trạng thái lô">
                          Không đọc được trạng thái lô trên chuỗi lúc này, nên chưa thể thu hồi cả lô. Bấm
                          "Tra văn bằng" để thử lại.
                        </Alert>
                      )}
                      <Alert tone="bad" title="Không hoàn tác được">
                        Dùng khi khoá đơn vị cấp bị lộ. Mọi văn bằng trong lô, kể cả văn bằng thật, sẽ báo đã
                        thu hồi vĩnh viễn; muốn dùng lại phải cấp lại. Lý do ở ô phía trên cũng được ghi
                        lên chuỗi.
                      </Alert>
                      <Field label={`Gõ lại 8 ký tự đầu của gốc (${rootKey}) để xác nhận`} value={confirmRoot}
                        onChange={setConfirmRoot} mono placeholder={rootKey} />
                      <button className="btn-danger" type="button"
                        disabled={tx.busy || !!reasonErr || reason.trim().length < 2 || !rootConfirmed || rootUnknown}
                        onClick={revokeBatch}>Ký và thu hồi cả lô</button>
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
  );
}

