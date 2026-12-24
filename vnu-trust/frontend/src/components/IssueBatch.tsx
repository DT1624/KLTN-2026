import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useWallet } from "../hooks/useWallet";
import { useChainTx, useChainMode, type RunResult } from "../hooks/useChain";
import { ENTRY, hashArg, u64Arg, explorerTxUrl } from "../lib/chain";
import { VC_TYPE_DELEGATION, issuableTypesFor, maskLabel } from "../lib/constants";
import { readRoleRecord } from "../lib/didProfile";
import { emptyRecipient, recipientProblem, vcKindOf, isPostgrad, type RecipientForm } from "../lib/vcBuild";
import type { CatalogView } from "../lib/catalog";
import { useClassifications, useIssuerMajors } from "../hooks/useCatalog";
import {
  MAX_BATCH_ITEMS, MAX_START_RETRY, START_MISMATCH, BatchRowsError, finishBatch, isStartMismatchApi, prepareBatch,
  retryOnStartMismatch, type BuildPhase, type PreparedBatch, type PrepareState,
} from "../lib/issueBatch";
import { Alert, Field, Mono } from "./ui";
import TxProgress, { SignSheet } from "./ChainTx";
import Pager from "./Pager";
import RecipientFields from "./RecipientFields";
import CsvImport from "./CsvImport";
import { usePairs } from "../hooks/usePairs";

/** Từ ngần này dòng trở lên không vẽ từng khung nhập (1024 khung làm trình duyệt đơ) mà vẽ bảng xem trước + sửa từng dòng. */
const INLINE_MAX = 12;
const PREVIEW_PAGE = 50;

const PHASE_LABEL: Record<BuildPhase | "upload", string> = {
  recipients: "Kiểm người nhận trên chuỗi",
  build: "Dựng và ký văn bằng",
  seal: "Mã hoá phong bì",
  check: "Kiểm khô với dịch vụ",
  upload: "Ghi chỉ mục (tải phong bì theo phần)",
};

/**
 * Cấp văn bằng theo LÔ 1..1024: nhiều người nhận cùng một loại, một gốc Merkle, một giao dịch neo.
 * Chỉ số trạng thái là dải liền kề bắt đầu ở `next_index` của đơn vị (lệch ⇒ 3033 ⇒ đọc lại và dựng lại, tối đa
 * {@link MAX_START_RETRY} lần). Phong bì tải lên theo phần ≤ 128 mục; đóng trang giữa chừng thì tiếp tục từ bản ghi chờ
 * (xem PendingIndexPanel).
 *
 * `rows`/`onRowsChange` (tuỳ chọn): bên ngoài (nhập CSV, T4) điều khiển danh sách; bỏ trống thì component tự giữ.
 */
export default function IssueBatch({ rows: rowsProp, onRowsChange }: {
  rows?: RecipientForm[]; onRowsChange?: (rows: RecipientForm[]) => void;
}) {
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const tx = useChainTx();
  const { live } = useChainMode();
  const [done, setDone] = useState<{ count: number; root: string; txHash: string; submitted: boolean; unchanged: number } | null>(null);
  const [vaultWarn, setVaultWarn] = useState<string | null>(null);
  const [anchoredNote, setAnchoredNote] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [progress, setProgress] = useState<{ phase: BuildPhase | "upload"; done: number; total: number } | null>(null);
  const [retryNote, setRetryNote] = useState<string | null>(null);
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
  const [ownRows, setOwnRows] = useState<RecipientForm[]>([emptyRecipient()]);
  const rows = rowsProp ?? ownRows;
  const setRows = (f: RecipientForm[] | ((rs: RecipientForm[]) => RecipientForm[])) => {
    const next = typeof f === "function" ? f(rows) : f;
    if (rowsProp === undefined) setOwnRows(next);
    onRowsChange?.(next);
  };
  const kind = vcKindOf(vcType);

  // Danh mục của ví đang ký: chưa đọc được (đang tải/lỗi) thì thành phần là null ⇒ chỉ kiểm dạng, không chặn nhầm.
  const postgrad = isPostgrad(vcType);
  const classifications = useClassifications();
  const majors = useIssuerMajors(wallet?.address);
  const catalog = useMemo<CatalogView>(() => ({
    classifications: classifications.data?.map((c) => c.value) ?? null,
    majors: majors.data ?? null,
  }), [classifications.data, majors.data]);
  const pairs = usePairs().table?.pairs;
  const checkOpts = useMemo(() => ({ postgrad, catalog }), [postgrad, catalog]);
  // Dòng đã có nội dung (bỏ dòng trống mặc định) — nhập CSV nối vào sau các dòng này.
  const filledRows = useMemo(
    () => rows.filter((r) => Object.values(r).some((v) => v.trim() !== "")), [rows]);

  // Danh sách dài: bảng xem trước, mỗi lúc chỉ mở form của MỘT dòng.
  const bulk = rows.length > INLINE_MAX;
  const [editing, setEditing] = useState<number | null>(null);
  const [onlyBad, setOnlyBad] = useState(false);
  const [page, setPage] = useState(0);

  const setRow = (i: number, k: keyof RecipientForm, v: string) =>
    setRows((rs) => rs.map((r, j) => (j === i ? { ...r, [k]: v } : r)));
  const clearMarks = () => { setProblemsByRow({}); setGeneralProblems([]); setBadRecipients([]); };
  const addRow = () => {
    if (rows.length >= MAX_BATCH_ITEMS) return;
    setRows((rs) => [...rs, emptyRecipient()]);
    setEditing(rows.length);
    setPage(Math.floor(rows.length / PREVIEW_PAGE));
  };
  const removeRow = (i: number) => {
    clearMarks();
    setEditing(null);
    setRows((rs) => (rs.length <= 1 ? rs : rs.filter((_, j) => j !== i)));
  };
  /** Bỏ mọi dòng có người nhận không hợp lệ; đơn vị cấp bấm cấp lại cho phần còn lại (không tự cấp). */
  const dropBadRecipients = () => {
    const bad = new Set(badRecipients);
    clearMarks();
    setEditing(null);
    setRows((rs) => { const kept = rs.filter((_, j) => !bad.has(j)); return kept.length ? kept : [emptyRecipient()]; });
  };

  // Lỗi nhập của từng dòng (thiếu trường…), tính một lần cho cả danh sách.
  const formProblems = useMemo(() => rows.map((r) => recipientProblem(kind, r, checkOpts)), [rows, kind, checkOpts]);
  const firstIdx = formProblems.findIndex(Boolean);
  const firstProblem = firstIdx >= 0 ? `Dòng ${firstIdx + 1}: ${formProblems[firstIdx]}` : null;
  const badCount = rows.reduce((n, _, i) => n + (formProblems[i] || problemsByRow[i]?.length ? 1 : 0), 0);

  const issue = () => {
    if (!wallet) return;
    setDone(null);
    setVaultWarn(null);
    setAnchoredNote(null);
    setWarnings([]);
    setRetryNote(null);
    setProgress(null);
    clearMarks();
    const snapshot = rows.map((r) => ({ ...r }));
    const type = vcType;
    const snapOpts = checkOpts;
    const isLive = live;
    const state: PrepareState = { authKeys: null };
    let attemptNo = 0;

    const attempt = async (): Promise<RunResult<unknown>> => {
      let prepared: PreparedBatch | null = null;
      let stale = false;
      if (attemptNo++ > 0) setRetryNote(`Chỉ số kế tiếp đã đổi (có lần cấp xen vào) — dựng và ký lại lô, lần thử ${attemptNo - 1}/${MAX_START_RETRY}.`);
      const res = await tx.runDetailed({
        fn: ENTRY.anchorBatch,
        args: async () => {
          try {
            prepared = await prepareBatch({
              wallet, vcType: type, rows: snapshot, expiresAt, live: isLive, state, checkOpts: snapOpts,
              onPhase: (phase, d, t) => setProgress({ phase, done: d, total: t }),
            });
          } catch (e) {
            if (e instanceof BatchRowsError) {
              setProblemsByRow(e.byRow);
              setGeneralProblems(e.general);
              setBadRecipients(e.badRecipients);
              // Mở sẵn dòng lỗi đầu tiên để sửa ngay.
              const first = Object.keys(e.byRow).map(Number).sort((a, b) => a - b)[0];
              if (first !== undefined) { setEditing(first); setPage(Math.floor(first / PREVIEW_PAGE)); }
            } else if (isStartMismatchApi(e)) {
              stale = true;
            }
            throw e;
          }
          setWarnings(prepared.warnings);
          const b = prepared.built;
          // v3: anchor_batch(root, vc_type, start, count) với dải LIỀN KỀ, start == next_index (3033 nếu lệch).
          return [hashArg(b.root), u64Arg(type), u64Arg(b.start), u64Arg(b.count)];
        },
        index: async (out) => {
          if (!prepared) throw new Error("Thiếu dữ liệu lô — thử lại");
          setProgress({ phase: "upload", done: 0, total: prepared.parts.length });
          try {
            const r = await finishBatch({
              wallet, prepared, txHash: out.hash,
              onProgress: (d, t) => setProgress({ phase: "upload", done: d, total: t }),
              // Lô đã neo và bản ghi chờ đã lưu: xoá dòng đã cấp (cả lô) kể cả khi tải phần sau thất bại, để "Ghi tiếp chỉ mục"
              // không dẫn tới cấp trùng.
              onAnchored: () => {
                setRows([emptyRecipient()]);
                setEditing(null);
                setExpiresAt("");
                setAnchoredNote("Lô đã neo; phần còn lại ghi ở bảng Ghi tiếp chỉ mục.");
              },
            });
            setDone({ count: prepared.built.count, root: prepared.built.root, txHash: out.hash, submitted: out.submitted, unchanged: r.unchanged });
            setVaultWarn(r.vaultWarn);
            setRows([emptyRecipient()]);
            setEditing(null);
            setExpiresAt("");
            return r;
          } finally {
            qc.invalidateQueries({ queryKey: ["issuer"] });
          }
        },
      });
      // Tuyến kiểm khô báo start lệch (lúc chưa ký gì) cùng nghĩa với 3033.
      return stale ? { ...res, abortCode: START_MISMATCH } : res;
    };
    void retryOnStartMismatch(attempt).then((exhausted) => {
      if (exhausted) setGeneralProblems([`Chuỗi vẫn báo chỉ số bắt đầu lệch sau ${MAX_START_RETRY} lần dựng lại — có đơn vị khác (hoặc phiên khác của bạn) đang cấp liên tục; thử lại sau ít phút.`]);
    });
  };

  const rowForm = (i: number) => (
    <fieldset key={i} className="min-w-0 border border-rule rounded-sheet p-4">
      <legend className="text-base font-semibold px-1">Người nhận {i + 1}</legend>
      <RecipientFields kind={kind} row={rows[i]!} onChange={(k, v) => setRow(i, k, v)} postgrad={postgrad} />
      {problemsByRow[i]?.length ? (
        <ul className="mt-3 text-sm text-son space-y-1" role="alert">
          {problemsByRow[i]!.map((m, j) => <li key={j}>{m}</li>)}
        </ul>
      ) : null}
      <div className="mt-3 flex flex-wrap gap-3">
        {rows.length > 1 && (
          <button type="button" className="btn-quiet" disabled={tx.busy} onClick={() => removeRow(i)}>
            Bỏ người nhận này
          </button>
        )}
        {bulk && <button type="button" className="btn-secondary" onClick={() => setEditing(null)}>Xong</button>}
      </div>
    </fieldset>
  );

  // Bảng xem trước (danh sách dài): chỉ vẽ một trang; dòng lỗi lên đầu khi lọc.
  const listed = useMemo(() => {
    const idx = rows.map((_, i) => i);
    return onlyBad ? idx.filter((i) => formProblems[i] || problemsByRow[i]?.length) : idx;
  }, [rows, onlyBad, formProblems, problemsByRow]);
  const pages = Math.max(1, Math.ceil(listed.length / PREVIEW_PAGE));
  const curPage = Math.min(page, pages - 1);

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

        <CsvImport vcType={vcType} postgrad={postgrad} catalog={catalog} existing={filledRows} disabled={tx.busy} pairs={pairs}
          onImport={(imported) => {
            clearMarks();
            setEditing(null);
            setPage(0);
            setRows([...filledRows, ...imported].slice(0, MAX_BATCH_ITEMS));
          }} />

        {!bulk && rows.map((_, i) => rowForm(i))}

        {bulk && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-4">
              <p className="text-sm">
                {rows.length} người nhận{badCount > 0 && <>, <strong className="text-son">{badCount} dòng có lỗi</strong></>}.
              </p>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="w-5 h-5" checked={onlyBad}
                  onChange={(e) => { setOnlyBad(e.target.checked); setPage(0); }} />
                Chỉ hiện dòng lỗi
              </label>
            </div>
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>#</th><th>Địa chỉ ví</th><th>Họ và tên</th><th>Tình trạng</th><th></th></tr></thead>
                <tbody>
                  {listed.slice(curPage * PREVIEW_PAGE, (curPage + 1) * PREVIEW_PAGE).map((i) => {
                    const msg = formProblems[i] ?? problemsByRow[i]?.[0] ?? null;
                    return (
                      <tr key={i}>
                        <td className="tabular-nums">{i + 1}</td>
                        <td className="hex break-all">{rows[i]!.holderAddress.trim() ? `${rows[i]!.holderAddress.trim().slice(0, 12)}…` : "—"}</td>
                        <td>{rows[i]!.fullName.trim() || "—"}</td>
                        <td className={msg ? "text-son" : "text-muted"}>{msg ?? "Đủ thông tin"}</td>
                        <td className="text-right whitespace-nowrap space-x-1">
                          <button type="button" className="btn-quiet" disabled={tx.busy} onClick={() => setEditing(i)}>Sửa</button>
                          <button type="button" className="btn-quiet" disabled={tx.busy} onClick={() => removeRow(i)}>Bỏ</button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <Pager page={curPage} pages={pages} hasNext={curPage < pages - 1} onPage={setPage} />
            {editing !== null && editing < rows.length && rowForm(editing)}
          </div>
        )}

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
          {bulk && problemCount > 0 && !tx.busy && Object.keys(problemsByRow).length > 0 && (
            <ul className="text-sm text-son space-y-1 max-h-48 overflow-y-auto" role="alert">
              {Object.keys(problemsByRow).map(Number).sort((a, b) => a - b).slice(0, 50)
                .flatMap((i) => problemsByRow[i]!.map((m, j) => <li key={`${i}-${j}`}>{m}</li>))}
            </ul>
          )}
          {progress && tx.busy && (
            <div role="status" className="text-sm">
              <p>{PHASE_LABEL[progress.phase]}: {progress.done}/{progress.total}{progress.phase === "upload" ? " phần" : ""}</p>
              <progress className="w-full" value={progress.done} max={Math.max(progress.total, 1)} />
            </div>
          )}
          {retryNote && tx.busy && <p className="text-sm text-muted">{retryNote}</p>}
          {warnings.length > 0 && tx.busy && (
            <Alert tone="warn" title="Lưu ý">
              <ul className="list-disc pl-5">{warnings.map((m, j) => <li key={j}>{m}</li>)}</ul>
            </Alert>
          )}
          <TxProgress tx={tx} okTitle="Đã cấp lô văn bằng" />
          {done && tx.step === "done" && (
            <Alert tone="ok" title={`Đã cấp ${done.count} văn bằng`}>
              Gốc Merkle của lô: <Mono value={done.root} />.
              {done.submitted && <> Giao dịch neo: <a className="link" href={explorerTxUrl(done.txHash)} target="_blank" rel="noreferrer">xem trên explorer</a>.</>}
              {done.unchanged > 0 && <> {done.unchanged} mục đã có sẵn từ lần gửi trước.</>}
            </Alert>
          )}
          {anchoredNote && !tx.busy && <Alert tone="info" title="Lô đã neo">{anchoredNote}</Alert>}
          {vaultWarn && tx.step === "done" &&<Alert tone="warn" title="Két trên thiết bị">{vaultWarn}</Alert>}
        </div>
      </form>
    </SignSheet>
  );
}
