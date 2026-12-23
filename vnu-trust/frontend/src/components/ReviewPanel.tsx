import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Credential } from "../lib/api";
import { useAuthorityRoot, useChainTx } from "../hooks/useChain";
import { ENTRY, u64Arg, reasonBody } from "../lib/chain";
import { maskLabel } from "../lib/constants";
import { Section, Alert, Field, StatusBadge, Spinner, Empty, Badge } from "./ui";
import ReasonSelect from "./ReasonSelect";
import CouncilNote from "./CouncilNote";
import TxProgress, { SignSheet } from "./ChainTx";
import Pager from "./Pager";
import { PAGE_SIZE } from "../lib/pageSize";

/** Trần mỗi giao dịch `_many` — khớp MAX_BATCH trong status_list.move (v3: 1024). */
const MAX_BATCH = 1024;

/** Số văn bằng mỗi trang khi mở danh sách (limit gửi lên máy chủ, trần 100). */
const REVIEW_PAGE = PAGE_SIZE;

interface BatchResult { changed: string[]; skipped: string[]; stale: string[] }

/**
 * Xem xét văn bằng theo lô (C2, nâng cấp 13/11/2026).
 *
 * Thu hồi một đơn vị cấp bằng KHÔNG làm văn bằng họ đã cấp mất hiệu lực — đó là
 * văn bằng thật của người học. Cấp trên mở danh sách, chọn những văn bằng cần
 * xử lý rồi ký MỘT giao dịch `status_list::*_one` (khi chọn 1) hoặc `*_many` (≤ 1024, chỉ số tăng dần):
 *  - admin: văn bằng của bất kỳ ai, nhưng CHỈ tạm ngưng / kích hoạt lại (thu hồi là việc của Hội đồng, v3);
 *  - issuer cha: chỉ văn bằng do sub-issuer của mình cấp, tạm ngưng hoặc thu hồi.
 * Hợp đồng tự phân quyền theo người ký. Một lô chỉ thuộc MỘT đơn vị cấp (danh sách trạng
 * thái là của từng đơn vị). `_many` bỏ qua mục đã ở trạng thái đích / đã thu hồi thay vì làm
 * hỏng cả lô — kết quả báo rõ mục nào đổi, mục nào bị bỏ qua; `_one` thì abort nếu không áp được.
 */
export default function ReviewPanel({ mode, issuers, preset }: {
  mode: "admin" | "parent";
  /** Gợi ý địa chỉ (issuer cha: danh sách sub-issuer của mình). */
  issuers?: { address: string; label: string | null }[];
  /** Đổ sẵn địa chỉ đơn vị + gốc Merkle (từ bảng "Các lô của một đơn vị"); `n` đổi mỗi lần bấm để áp lại. */
  preset?: { address: string; merkleRoot: string; n: number } | null;
}) {
  const qc = useQueryClient();
  const tx = useChainTx();
  // Thu hồi ở tuyến admin chỉ ký trực tiếp được khi root còn là ví đơn; root là hội đồng thì dẫn sang trang Hội đồng.
  const adminCanRevoke = useAuthorityRoot(mode === "admin").data?.callerIsRoot ?? false;
  const canRevoke = mode !== "admin" || adminCanRevoke;
  const [address, setAddress] = useState("");
  const [query, setQuery] = useState("");
  // Lọc theo gốc Merkle (chỉ tuyến admin có `?merkleRoot=`); rỗng = mọi văn bằng của đơn vị.
  const [rootInput, setRootInput] = useState("");
  const [rootFilter, setRootFilter] = useState("");
  // Giữ cả bản ghi (không chỉ id) để lựa chọn còn nguyên khi chuyển trang.
  const [picked, setPicked] = useState<Map<string, Credential>>(new Map());
  const [issuerPage, setIssuerPage] = useState(0);
  const [reason, setReason] = useState<number | null>(null);
  const [result, setResult] = useState<BatchResult | null>(null);
  const [last, setLast] = useState<{ action: "suspend" | "revoke" | "reinstate"; n: number } | null>(null);

  const [page, setPage] = useState(0);
  const listPath = (mode === "admin"
    ? `/admin/issuers/${query}/credentials`
    : `/issuer/review/${query}/credentials`) + `?limit=${REVIEW_PAGE}&offset=${page * REVIEW_PAGE}`
    + (mode === "admin" && rootFilter ? `&merkleRoot=${rootFilter}` : "");
  const list = useQuery({
    queryKey: ["review", mode, query, rootFilter, page],
    queryFn: () => api.get<Credential[]>(listPath),
    enabled: /^0x[0-9a-fA-F]{64}$/.test(query),
  });

  // Chỉ chọn được văn bằng có chỉ số trạng thái và chưa thu hồi.
  const selectable = useMemo(
    () => (list.data ?? []).filter((c) => c.status_index != null && (c.effective?.status ?? c.status) !== "revoked"),
    [list.data],
  );
  const suspendedOnPage = selectable.filter((c) => (c.effective?.status ?? c.status) === "suspended");
  const chosen = [...picked.values()];
  const pageAllPicked = selectable.length > 0 && selectable.every((c) => picked.has(c.vc_id));
  const tooMany = chosen.length > MAX_BATCH;
  // Giao diện chặn chọn lẫn: danh sách trạng thái là của từng đơn vị cấp.
  const issuerSet = new Set(chosen.map((c) => c.issuer_address.toLowerCase()));
  const mixed = issuerSet.size > 1;
  const reasonErr = reason === null;

  const toggle = (c: Credential) => setPicked((s) => {
    const n = new Map(s);
    if (n.has(c.vc_id)) n.delete(c.vc_id); else n.set(c.vc_id, c);
    return n;
  });

  // Áp bộ lọc đổ sẵn từ bảng lô (mỗi lần bấm `n` đổi).
  useEffect(() => {
    if (!preset) return;
    setAddress(preset.address);
    setQuery(preset.address.toLowerCase());
    setRootInput(preset.merkleRoot);
    setRootFilter(preset.merkleRoot.toLowerCase());
    setPage(0); setPicked(new Map()); setResult(null); tx.reset();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [preset?.n]);

  const act = (action: "suspend" | "revoke" | "reinstate") => {
    // Hợp đồng đòi chỉ số TĂNG DẦN NGHIÊM NGẶT; backend đối chiếu đúng thứ tự này.
    const rows = [...chosen].sort((a, b) => (a.status_index ?? 0) - (b.status_index ?? 0));
    if (!rows.length || mixed || reason === null) return;
    const code = reason;
    const idx = rows.map((r) => u64Arg(r.status_index!));
    if (action === "revoke" && !canRevoke) return;
    // Đủ ba hành động (đừng ký suspend khi kích hoạt lại). Một mục ⇒ `_one` (cùng hàm với dịch vụ chọn cho vcIds chỉ có một mã,
    // abort nếu không áp được); từ hai mục ⇒ `_many` (bỏ qua mục không áp được thay vì hỏng cả lô).
    const one = rows.length === 1;
    const fn = action === "revoke" ? (one ? ENTRY.revokeOne : ENTRY.revokeMany)
      : action === "reinstate" ? (one ? ENTRY.reinstateOne : ENTRY.reinstateMany)
        : (one ? ENTRY.suspendOne : ENTRY.suspendMany);
    setResult(null);
    setLast({ action, n: rows.length });
    void tx.runDetailed({
      fn, args: [rows[0]!.issuer_address, one ? idx[0]! : idx, code],
      index: async (out) => {
        const r = await api.post<BatchResult>(mode === "admin" ? "/admin/credentials/batch" : "/issuer/review/batch", {
          action, vcIds: rows.map((x) => x.vc_id), ...reasonBody(code), txHash: out.hash,
        });
        setResult(r);
        setPicked(new Map());
        qc.invalidateQueries({ queryKey: ["review"] });
        qc.invalidateQueries({ queryKey: [mode === "admin" ? "admin" : "issuer"] });
        return r;
      },
    });
  };

  const valid = /^0x[0-9a-fA-F]{64}$/.test(address.trim());
  const rootValid = mode !== "admin" || rootInput.trim() === "" || /^0x[0-9a-fA-F]{64}$/.test(rootInput.trim());
  // Kích hoạt lại chỉ áp được cho văn bằng đang tạm ngưng: nút chỉ mở khi mọi mục đã chọn đều đang tạm ngưng.
  const allSuspended = chosen.length > 0 && chosen.every((c) => (c.effective?.status ?? c.status) === "suspended");
  const issuerPages = Math.max(1, Math.ceil((issuers?.length ?? 0) / PAGE_SIZE));
  const curIssuerPage = Math.min(issuerPage, issuerPages - 1);

  return (
    <Section
      title={mode === "admin" ? "Xem xét văn bằng của một đơn vị" : "Xem xét văn bằng của đơn vị cấp dưới"}
      description={mode === "admin"
        ? "Dùng sau khi thu hồi hoặc tạm ngưng một đơn vị: văn bằng họ đã cấp vẫn còn hiệu lực cho tới khi được xem xét. Quản trị viên tạm ngưng hoặc kích hoạt lại; thu hồi do Hội đồng quyết định."
        : "Tạm ngưng hoặc thu hồi văn bằng do đơn vị được uỷ quyền của bạn cấp. Kích hoạt lại chỉ quản trị viên làm được."}>
      <form className="flex flex-col sm:flex-row gap-3 sm:items-end"
        onSubmit={(e) => {
          e.preventDefault(); setQuery(address.trim().toLowerCase());
          setRootFilter(mode === "admin" && rootValid ? rootInput.trim().toLowerCase() : "");
          setPage(0); setPicked(new Map()); setResult(null); tx.reset();
        }}>
        <div className="flex-1">
          <Field label="Địa chỉ đơn vị cấp bằng" value={address} onChange={setAddress} mono required placeholder="0x…" />
        </div>
        {mode === "admin" && (
          <div className="flex-1">
            <Field label="Gốc Merkle của lô (tuỳ chọn, để trống = mọi văn bằng của đơn vị)" value={rootInput} onChange={setRootInput} mono placeholder="0x…"
              hint={rootInput.trim() && !rootValid ? "Gốc Merkle gồm 0x và 64 ký tự hex." : undefined} />
          </div>
        )}
        <button className="btn-secondary sm:w-44" type="submit" disabled={!valid || !rootValid}>Mở danh sách</button>
      </form>
      {issuers && issuers.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-2">
          {issuers.slice(curIssuerPage * PAGE_SIZE, (curIssuerPage + 1) * PAGE_SIZE).map((s) => (
            <button key={s.address} type="button" className="btn-quiet"
              onClick={() => { setAddress(s.address); setQuery(s.address.toLowerCase()); setRootFilter(""); setRootInput(""); setPage(0); setPicked(new Map()); setResult(null); }}>
              {s.label ?? s.address.slice(0, 10) + "…"}
            </button>
          ))}
          <div className="basis-full">
            <Pager page={curIssuerPage} pages={issuerPages} hasNext={curIssuerPage < issuerPages - 1} onPage={setIssuerPage} />
          </div>
        </div>
      )}

      {list.isLoading && <div className="mt-4"><Spinner /></div>}
      {list.error && <div className="mt-4"><Alert tone="bad" title="Không mở được danh sách">{(list.error as Error).message}</Alert></div>}
      {list.data && list.data.length === 0 && page === 0 && <div className="mt-4"><Empty title="Đơn vị này chưa cấp văn bằng nào" /></div>}
      {list.data && list.data.length === 0 && page > 0 && (
        <div className="mt-4">
          <Alert tone="info">Không còn văn bằng ở trang này.</Alert>
          <Pager page={page} hasNext={false} onPage={(p) => { setPage(p); }} />
        </div>
      )}

      {list.data && list.data.length > 0 && (
        <div className="mt-5 space-y-4">
          <div className="flex items-center justify-between text-sm">
            <span className="text-muted">
              {list.data.length} văn bằng ở trang này, chọn được {selectable.length}, đã chọn <strong>{chosen.length}</strong>
            </span>
            <button type="button" className="btn-quiet"
              onClick={() => setPicked((s) => {
                const n = new Map(s);
                if (pageAllPicked) selectable.forEach((c) => n.delete(c.vc_id));
                else for (const c of selectable) { if (n.size >= MAX_BATCH) break; n.set(c.vc_id, c); }
                return n;
              })}>
              {pageAllPicked ? "Bỏ chọn" : `Chọn tối đa ${MAX_BATCH}`}
            </button>
          </div>
          <div>
            <button type="button" className="btn-quiet" disabled={!suspendedOnPage.length}
              onClick={() => setPicked((s) => {
                const n = new Map(s);
                for (const c of suspendedOnPage) { if (n.size >= MAX_BATCH) break; n.set(c.vc_id, c); }
                return n;
              })}>
              Chọn các văn bằng đang tạm ngưng
            </button>
          </div>
          <div className="overflow-x-auto max-h-96">
            <table className="table">
              <thead>
                <tr><th></th><th>Chỉ số</th><th>Loại</th><th>Ngày cấp</th><th>Trạng thái</th></tr>
              </thead>
              <tbody>
                {list.data.map((c) => {
                  const can = c.status_index != null && (c.effective?.status ?? c.status) !== "revoked";
                  return (
                    <tr key={c.vc_id}>
                      <td>
                        <input type="checkbox" className="w-5 h-5" disabled={!can} checked={picked.has(c.vc_id)} onChange={() => toggle(c)}
                          aria-label={`Chọn văn bằng chỉ số ${c.status_index ?? c.vc_id}`} />
                      </td>
                      <td className="hex">{c.status_index ?? "không có"}</td>
                      <td>{maskLabel(c.vc_type)}</td>
                      <td>{new Date(c.issued_at).toLocaleDateString("vi-VN")}</td>
                      <td className="space-x-1"><StatusBadge status={c.effective?.status ?? c.status} />
                        {c.replaced_by_vc_id && <Badge tone="muted">đã thay</Badge>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <Pager page={page} hasNext={list.data.length >= REVIEW_PAGE}
            onPage={(p) => { setPage(p); }} />

          {tooMany && <Alert tone="warn" title="Quá nhiều văn bằng">Mỗi giao dịch xử lý tối đa {MAX_BATCH} văn bằng, hãy chia lô.</Alert>}
          {mixed && <Alert tone="warn" title="Chọn lẫn nhiều đơn vị cấp">Mỗi giao dịch chỉ xử lý văn bằng của MỘT đơn vị cấp. Bỏ bớt cho đến khi còn một đơn vị.</Alert>}
          <SignSheet tx={tx}>
            <div className="space-y-4">
              <ReasonSelect label="Lý do (ghi mã lên chuỗi và vào nhật ký kiểm toán)" value={reason} onChange={setReason} />
              <div className="flex flex-wrap gap-3">
                <button className="btn-secondary" type="button"
                  disabled={!chosen.length || tooMany || mixed || reasonErr || tx.busy}
                  onClick={() => act("suspend")}>Ký và tạm ngưng {chosen.length || ""} văn bằng</button>
                {canRevoke && (
                  <button className="btn-danger" type="button"
                    disabled={!chosen.length || tooMany || mixed || reasonErr || tx.busy}
                    onClick={() => act("revoke")}>Ký và thu hồi {chosen.length || ""} văn bằng</button>
                )}
                {mode === "admin" && (
                  <button className="btn-primary" type="button"
                    disabled={!allSuspended || tooMany || mixed || !!reasonErr || tx.busy}
                    onClick={() => act("reinstate")}>Ký và kích hoạt lại {chosen.length || ""} văn bằng</button>
                )}
              </div>
              {mode === "admin" && chosen.length > 0 && !allSuspended && (
                <p className="text-sm text-muted">Kích hoạt lại chỉ áp dụng khi mọi văn bằng đã chọn đang tạm ngưng.</p>
              )}
              {!canRevoke && <CouncilNote>Quản trị viên không thu hồi được văn bằng của đơn vị khác.</CouncilNote>}
              <TxProgress tx={tx} okTitle={last
                ? `Đã ${last.action === "revoke" ? "thu hồi" : last.action === "reinstate" ? "kích hoạt lại" : "tạm ngưng"} ${last.n} văn bằng`
                : "Đã xử lý văn bằng"} />
            </div>
          </SignSheet>
          {result && (
            <Alert tone={result.stale.length ? "warn" : "ok"} title="Kết quả">
              Đã đổi {result.changed.length}, bỏ qua {result.skipped.length} (đã ở trạng thái đích, đã thu hồi hoặc hết hạn).
              {result.stale.length > 0 && <> {result.stale.length} văn bằng đã bị thao tác khác chen vào, hãy tải lại danh sách.</>}
            </Alert>
          )}
        </div>
      )}
    </Section>
  );
}
