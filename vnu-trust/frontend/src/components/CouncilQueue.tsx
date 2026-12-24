import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { checkApprovalProposal, describeCall, hexText, missingText, serviceFor, votingOf, type QueueItem } from "../lib/council";
import { MS_ENTRY, type CouncilQueue as QueueData } from "../lib/councilChain";
import { useChainTx } from "../hooks/useChain";
import { Alert, Badge, Empty, Mono, Row } from "./ui";
import TxProgress, { SignSheet } from "./ChainTx";

/** Kết quả thực thi để trang hiện bền: ok / warn (đã chạy trên chuỗi, chưa ghi chỉ mục) / bad (thất bại bên trong). */
export interface ExecResult { tone: "ok" | "warn" | "bad"; title: string; text: string }

const ago =(secs: number): string => {
  const s = Math.max(0, secs);
  return s >= 86400 ? `${Math.floor(s / 86400)} ngày` : s >= 3600 ? `${Math.floor(s / 3600)} giờ` : `${Math.max(1, Math.floor(s / 60))} phút`;
};

/**
 * Hàng đợi đề xuất của Hội đồng: bỏ phiếu thuận/chống và thực thi. Thực thi = gửi ĐÚNG hàm + đối số giải từ payload của đề xuất
 * (không dựng lại), qua `multisig_payload`, rồi gửi txHash thực thi cho tuyến dịch vụ tương ứng.
 * `me` = địa chỉ chuẩn hoá của người xem nếu là thành viên, ngược lại null (chỉ xem).
 */
export default function CouncilQueue({ multisig, threshold, me, data, onResult }: {
  multisig: string; threshold: number; me: string | null; data: QueueData;
  /** Kết quả thực thi báo lên TRANG (khung bền): thẻ đề xuất biến mất khi hàng đợi làm mới nên không đặt kết quả trong thẻ. */
  onResult: (r: ExecResult | null) => void;
}) {
  const qc = useQueryClient();
  const tx = useChainTx();
  const [ids, setIds] = useState<Record<number, string>>({});
  const [last, setLast] = useState("");
  const [note, setNote] = useState("");
  // Lượt thực thi đang chờ kết quả; `reported` = đã báo (thành công hoặc lỗi chỉ mục), để effect lỗi không báo đè.
  const exec = useRef<{ label: string; reported: boolean } | null>(null);
  const now = Math.floor(Date.now() / 1000);

  // Đề xuất approve_issuer: tải chứng thư từ CID trong đề xuất và đối chiếu với đối số. Chưa có kết quả = đang tải (khoá nút).
  const [approvals, setApprovals] = useState<Record<number, ReturnType<typeof checkApprovalProposal>>>({});
  useEffect(() => {
    let alive = true;
    for (const it of data.items) {
      if (!it.rec.ok || it.rec.short !== "authority::approve_issuer") continue;
      const args = it.rec.args;
      const seq = it.seq;
      void (async () => {
        let r: ReturnType<typeof checkApprovalProposal>;
        try {
          const doc = await api.getAnonymous<unknown>(`/approvals/${encodeURIComponent(hexText(String(args[2])))}`);
          r = checkApprovalProposal(doc, args);
        } catch (e) {
          r = { ok: false, why: `Không tải được chứng thư uỷ quyền: ${(e as Error).message}` };
        }
        if (alive) setApprovals((s) => ({ ...s, [seq]: r }));
      })();
    }
    return () => { alive = false; };
  }, [data.items]);

  // Giao dịch thực thi bị chuỗi từ chối (vd. TransactionExecutionFailed): ChainError chỉ tới được `tx.error`, nên báo ở đây.
  useEffect(() => {
    const e = exec.current;
    if (!e || e.reported || tx.step !== "error") return;
    e.reported = true;
    const why = (tx.error ?? "không rõ lý do").replace(/^Giao dịch đa chữ ký đã đủ phiếu nhưng việc bên trong thất bại:\s*/, "");
    onResult({ tone: "bad", title: `Thực thi thất bại bên trong: ${e.label}`, text: why });
  }, [tx.step, tx.error, onResult]);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["council"] });
    void qc.invalidateQueries({ queryKey: ["authority"] });
    void qc.invalidateQueries({ queryKey: ["admin"] });
  };

  const vote = (it: QueueItem, approve: boolean) => {
    exec.current = null;
    setLast(approve ? "Đã bỏ phiếu thuận" : "Đã bỏ phiếu chống"); setNote("");
    void tx.run({
      fn: approve ? MS_ENTRY.approve : MS_ENTRY.reject,
      args: [multisig, String(it.seq)],
      index: async () => { refresh(); return true; },
    });
  };

  // Gỡ đề xuất đầu hàng đã bị từ chối đủ ngưỡng: giao dịch thường của thành viên (không `via`), xong thì làm mới hàng đợi.
  const removeRejected = () => {
    exec.current = null;
    setLast("Đã gỡ đề xuất bị từ chối"); setNote("");
    void tx.run({
      fn: MS_ENTRY.removeRejected,
      args: [multisig],
      index: async () => { refresh(); return true; },
    });
  };

  const execute = (it: QueueItem) => {
    const rec = it.rec;
    if (!rec.ok) return;
    setLast("Đã thực thi"); setNote(""); onResult(null);
    const label = `#${it.seq} · ${describeCall(rec.short, rec.args)?.label ?? rec.short}`;
    const state = { label, reported: false };
    exec.current = state;
    // Mã văn bằng chỉ có ở người thực thi: chuỗi chỉ lưu (đơn vị, chỉ số).
    const vcIds = (ids[it.seq] ?? "").split(/[\s,;]+/).filter(Boolean);
    void tx.run({
      fn: rec.fn, args: rec.args, via: { multisig },
      index: async (out) => {
        const s = serviceFor(rec.short, rec.args, { vcIds });
        let r: unknown = null;
        if (s) {
          try { r = await api.post(s.path, s.body(out.hash)); } catch (e) {
            state.reported = true;
            onResult({
              tone: "warn", title: `Đã chạy trên chuỗi, chưa ghi chỉ mục: ${label}`,
              text: `Đã chạy trên chuỗi (${out.hash}), chưa ghi chỉ mục — ${(e as Error).message}. Không thực thi lại.`,
            });
            throw new Error(`Việc đã được thực thi trên chuỗi (${out.hash}) nhưng ghi chỉ mục lỗi: ${(e as Error).message}. Không thực thi lại.`);
          }
        } else {
          setNote("Việc đã xong trên chuỗi. Chỉ mục ứng dụng chưa cập nhật (không có tuyến dịch vụ hoặc chưa nhập mã văn bằng); chuỗi là nguồn sự thật.");
        }
        state.reported = true;
        onResult({ tone: "ok", title: `Đã thực thi: ${label}`, text: `Giao dịch ${out.hash}` });
        refresh();
        return r;
      },
    });
  };

  if (data.items.length === 0) {
    return <Empty title="Không có đề xuất nào đang chờ" hint="Tạo đề xuất ở thẻ “Tạo đề xuất”." />;
  }

  return (
    <div className="space-y-4">
      {data.items.map((it, i) => {
        const v0 = votingOf(it, threshold, me, i === 0, now);
        const ap = it.rec.ok && it.rec.short === "authority::approve_issuer" ? (approvals[it.seq] ?? "loading") : null;
        // Chứng thư chưa tải/không khớp đề xuất ⇒ khoá thuận và thực thi (chống vẫn được).
        const apBad = ap !== null && (ap === "loading" || !ap.ok);
        const v = apBad ? { ...v0, canApprove: false, canExecute: false } : v0;
        const d = it.rec.ok ? describeCall(it.rec.short, it.rec.args) : null;
        const needsIds = it.rec.ok && it.rec.short.startsWith("status_list::");
        return (
          <section key={it.seq} className="sheet p-5 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-semibold">#{it.seq} · {d ? d.label : "Không nhận diện được"}</h3>
              {v.stale && <Badge tone="warn">Đã quá 7 ngày, nên từ chối</Badge>}
              {v.rejected && <Badge tone="bad">Đủ phiếu chống</Badge>}
              {!v.isHead && <Badge tone="muted">Chờ đề xuất trước</Badge>}
            </div>

            {d ? (
              <dl className="grid gap-y-2">
                {d.rows.map((r) => (
                  <Row key={r.name} label={r.name}>{r.mono ? <Mono value={r.value} /> : r.value}</Row>
                ))}
              </dl>
            ) : (
              <Alert tone="warn" title="Không nhận diện được đề xuất này">
                {it.rec.ok ? "" : it.rec.why}. Giao diện không cho thực thi đề xuất không nhận diện được; bạn chỉ nên bỏ phiếu chống.
              </Alert>
            )}

            {ap === "loading" && <p className="text-sm text-muted">Đang tải chứng thư uỷ quyền để đối chiếu…</p>}
            {ap && ap !== "loading" && (ap.ok ? (
              <dl className="grid gap-y-2">
                <Row label="Tên đơn vị trong chứng thư">{ap.name ?? "(không ghi)"}</Row>
                <Row label="Mã đơn vị trong chứng thư">{ap.code ?? "(không ghi)"}</Row>
              </dl>
            ) : (
              <Alert tone="bad" title="Chứng thư không khớp đề xuất">
                {ap.why}. Không thể bỏ phiếu thuận hay thực thi đề xuất này.
              </Alert>
            ))}

            <dl className="grid gap-y-2">
              <Row label="Người tạo"><Mono value={it.creator} /></Row>
              <Row label="Tuổi đề xuất">{ago(now - it.createdAt)}</Row>
              <Row label="Phiếu">
                {v.yes} thuận · {v.no} chống · cần {threshold} thuận — {missingText(v.missing)}
                {v.myVote !== null && <span className="text-muted"> (bạn đã bỏ phiếu {v.myVote ? "thuận" : "chống"})</span>}
              </Row>
            </dl>

            {v.rejected && (
              <Alert tone="warn" title="Đề xuất đã bị từ chối đủ ngưỡng">
                {v.isHead
                  ? "Thành viên có thể gỡ đề xuất này khỏi hàng đợi để các đề xuất sau được xử lý."
                  : "Chờ đề xuất đứng trước được xử lý; chuỗi chỉ gỡ đề xuất ở đầu hàng."}
                {me && v.isHead && (
                  <div className="mt-3">
                    <button type="button" className="btn-secondary" disabled={tx.busy} onClick={removeRejected}>
                      Gỡ đề xuất bị từ chối
                    </button>
                  </div>
                )}
              </Alert>
            )}

            {needsIds && v.canExecute && (
              <div>
                <label className="label" htmlFor={`ids-${it.seq}`}>Mã văn bằng (tuỳ chọn, để cập nhật chỉ mục sau khi thực thi)</label>
                <textarea id={`ids-${it.seq}`} className="input hex" rows={2} value={ids[it.seq] ?? ""}
                  onChange={(e) => setIds((s) => ({ ...s, [it.seq]: e.target.value }))} />
              </div>
            )}

            {me && (
              <div className="flex flex-wrap gap-3">
                <button type="button" className="btn-secondary" disabled={tx.busy || !v.canApprove} onClick={() => vote(it, true)}>
                  Bỏ phiếu thuận
                </button>
                <button type="button" className="btn-secondary" disabled={tx.busy || !v.canReject} onClick={() => vote(it, false)}>
                  Bỏ phiếu chống
                </button>
                <button type="button" className="btn-primary" disabled={tx.busy || !v.canExecute} onClick={() => execute(it)}
                  title={!v.isHead ? "Chuỗi thực thi theo thứ tự: chờ đề xuất đứng trước" : v.readyForMe ? undefined : missingText(v.missing)}>
                  Thực thi
                </button>
              </div>
            )}
            {i === 0 && data.headReady === true && !v.canExecute && me && it.rec.ok && (
              <p className="text-sm text-muted">Chuỗi báo đề xuất này đã đủ phiếu.</p>
            )}
          </section>
        );
      })}
      <SignSheet tx={tx}>
        <TxProgress tx={tx} okTitle={last || "Đã ký"} />
        {note && <div className="mt-3"><Alert tone="info">{note}</Alert></div>}
        {tx.step === "idle" && <p className="text-sm text-muted">Mỗi lượt bỏ phiếu hoặc thực thi do ví của bạn ký.</p>}
      </SignSheet>
    </div>
  );
}
