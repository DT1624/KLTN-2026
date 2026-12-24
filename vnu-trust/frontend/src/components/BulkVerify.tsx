import { useEffect, useId, useRef, useState } from "react";
import { api } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useT } from "../hooks/useLang";
import {
  BULK_GROUPS, BULK_MAX, bulkCsv, collectLinks, linksFromRecords, newBulkCache, rowDetail, rowNotes, rowStatus, rowTitle,
  runBulk, toRecheck, type BulkGroup, type BulkLink, type BulkRow,
} from "../lib/bulkVerify";
import { CSV_MAX_BYTES, parseCsv } from "../lib/csvImport";
import { isOle, isZip, readXlsx } from "../lib/xlsx";
import { chainViews, resetChainBreaker } from "../lib/verify";
import { seenOf, markSeen } from "../lib/vpSeen";
import { PAGE_SIZE } from "../lib/pageSize";
import Pager from "./Pager";
import { Alert, Badge, Section } from "./ui";

const TONE: Record<BulkGroup, "ok" | "bad" | "warn"> = { passed: "ok", failed: "bad", unchecked: "warn" };
const GROUPS: BulkGroup[] = ["passed", "failed", "unchecked"];

interface Bi { vi: string; en: string }

/** Thẻ "Nhiều liên kết" của trang xác minh: dán hoặc nạp danh sách, kết quả hiện dần, xuất CSV. */
export default function BulkVerify() {
  const { t, lang } = useT();
  const { wallet } = useWallet();
  const uid = useId();
  const [text, setText] = useState("");
  const [links, setLinks] = useState<BulkLink[]>([]);
  const [results, setResults] = useState<Map<number, BulkRow[]>>(new Map());
  const [running, setRunning] = useState(false);
  const [waiting, setWaiting] = useState(0);
  const [error, setError] = useState<Bi | null>(null);
  const [duplicates, setDuplicates] = useState(0);
  const [filter, setFilter] = useState<BulkGroup | null>(null);
  const [page, setPage] = useState(0);
  const [confirmExport, setConfirmExport] = useState(false);
  const abort = useRef<AbortController | null>(null);
  const cache = useRef(newBulkCache());
  /** Mã đã thấy TRƯỚC danh sách này: kiểm lại không tự cảnh báo vì chính lượt trước. */
  const seen = useRef<Map<string, number> | undefined>(undefined);

  // Rời trang thì huỷ; kết quả về muộn bị bỏ qua.
  useEffect(() => () => { abort.current?.abort(); abort.current = null; }, []);

  const run = async (targets: BulkLink[]) => {
    const ctl = new AbortController();
    abort.current = ctl;
    const live = () => abort.current === ctl;
    setRunning(true); setWaiting(0); setConfirmExport(false);
    setResults((m) => { const n = new Map(m); for (const l of targets) n.delete(l.n); return n; });
    try {
      await runBulk(targets, {
        deps: {
          // runBulk tự giãn nhịp và chờ khi 429: tắt thử lại của api.ts để không chồng hai lớp.
          fetchShare: (token) => api.getAnonymous(`/verify/share/${encodeURIComponent(token)}`, { retry: false }),
          views: chainViews({ crossCheck: true }),
        },
        cache: cache.current,
        signal: ctl.signal,
        ctx: { verifierDid: wallet?.did, seenChallenges: seen.current },
        onRows: (n, rows) => { if (live()) setResults((m) => new Map(m).set(n, rows)); },
        onWaiting: (s) => { if (live()) setWaiting(s); },
        onChallenge: (ch) => { if (wallet && !seenOf(wallet.address).has(ch)) markSeen(wallet.address, ch, Date.now()); },
      });
    } catch {
      if (live()) setError({ vi: "Không chạy được lượt kiểm, hãy thử lại.", en: "The run could not be completed. Please try again." });
    } finally {
      if (live()) { setRunning(false); setWaiting(0); }
    }
  };

  const start = () => {
    setError(null);
    const c = collectLinks(text.split(/\r?\n/));
    if (c.over) {
      setError({ vi: `Có ${c.links.length} liên kết, quá trần ${BULK_MAX} liên kết một lượt. Hãy chia danh sách.`, en: `${c.links.length} links exceed the limit of ${BULK_MAX} per run. Please split the list.` });
      return;
    }
    setLinks(c.links); setDuplicates(c.duplicates); setResults(new Map()); setFilter(null); setPage(0);
    cache.current = newBulkCache();
    seen.current = wallet ? seenOf(wallet.address) : undefined;
    void run(c.links);
  };

  const recheck = () => {
    resetChainBreaker();
    void run(toRecheck(links, results));
  };

  const pick = async (f: File | undefined) => {
    setError(null);
    if (!f) return;
    const bad = (vi: string, en: string) => setError({ vi, en });
    if (f.size > CSV_MAX_BYTES) { bad("Tệp quá lớn (tối đa 4 MB).", "The file is too large (4 MB at most)."); return; }
    try {
      const bytes = new Uint8Array(await f.arrayBuffer());
      let records: { cells: string[] }[];
      if (isZip(bytes) || isOle(bytes)) records = (await readXlsx(bytes)).find((s) => s.records.length > 0)?.records ?? [];
      else {
        const csv = parseCsv(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
        if (csv.error) throw new Error(csv.error);
        records = csv.records;
      }
      const lines = linksFromRecords(records);
      if (!lines) { bad("Không thấy cột liên kết trong tệp (cột “liên kết”, “link” hoặc “url”).", "No link column found in the file (a “link” or “url” column)."); return; }
      setText(lines.filter((x) => x.trim() !== "").join("\n"));
    } catch {
      bad("Không đọc được tệp. Hãy dùng tệp .xlsx hoặc CSV UTF-8.", "The file could not be read. Use an .xlsx or UTF-8 CSV file.");
    }
  };

  const download = () => {
    const url = URL.createObjectURL(new Blob([bulkCsv(links, results, lang)], { type: "text/csv;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url; a.download = "ket-qua-xac-minh.csv"; a.click();
    URL.revokeObjectURL(url);
    setConfirmExport(false);
  };

  const rows = links.flatMap((l) => (results.get(l.n) ?? []).map((row, i) => ({ row, token: l.token, id: `${l.n}-${i}` })));
  const count = (g: BulkGroup) => rows.filter((x) => x.row.group === g).length;
  const shown = filter ? rows.filter((x) => x.row.group === filter) : rows;
  const pages = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
  const cur = Math.min(page, pages - 1);
  const again = running ? 0 : toRecheck(links, results).length;

  return (
    <div className="space-y-6">
      <section className="sheet p-5">
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); start(); }}>
          <div>
            <label className="label" htmlFor={`${uid}-t`}>{t(`Liên kết chia sẻ, mỗi dòng một liên kết (tối đa ${BULK_MAX})`, `Share links, one per line (${BULK_MAX} at most)`)}</label>
            <textarea id={`${uid}-t`} className="input hex" rows={6} value={text} disabled={running} onChange={(e) => setText(e.target.value)}
              placeholder={t("…/verify/<mã>#k=<khoá>", "…/verify/<code>#k=<key>")} />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <label className="text-sm" htmlFor={`${uid}-f`}>{t("hoặc nạp tệp Excel, CSV có cột liên kết", "or load an Excel or CSV file with a link column")}</label>
            <input id={`${uid}-f`} type="file" accept=".xlsx,.csv,text/csv" disabled={running}
              onChange={(e) => { void pick(e.target.files?.[0]); e.target.value = ""; }} />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button className="btn-primary" disabled={running || text.trim() === ""}>{running ? t("Đang xác minh…", "Verifying…") : t("Xác minh tất cả", "Verify all")}</button>
            {running && <button type="button" className="btn-secondary" onClick={() => abort.current?.abort()}>{t("Dừng", "Stop")}</button>}
          </div>
        </form>
      </section>

      {error && <Alert tone="bad">{t(error.vi, error.en)}</Alert>}

      {links.length > 0 && (
        <Section title={t("Kết quả", "Results")}>
          <p role="status" aria-live="polite" className="text-sm text-muted">
            {t(`Đã kiểm ${results.size}/${links.length} liên kết.`, `Checked ${results.size} of ${links.length} links.`)}
            {duplicates > 0 && t(` Đã gộp ${duplicates} dòng trùng.`, ` Merged ${duplicates} duplicate line(s).`)}
            {waiting > 0 && t(` Máy chủ đang giới hạn lượt đọc, đang chờ ${waiting} giây rồi thử lại…`, ` The server is limiting requests; waiting ${waiting} s before retrying…`)}
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            {GROUPS.map((g) => (
              <button key={g} type="button" className={filter === g ? "btn-primary" : "btn-secondary"} aria-pressed={filter === g}
                onClick={() => { setFilter(filter === g ? null : g); setPage(0); }}>
                {BULK_GROUPS[g][lang]}: {count(g)}
              </button>
            ))}
            {again > 0 && <button type="button" className="btn-secondary" onClick={recheck}>{t("Kiểm lại phần chưa kiểm được", "Check the unchecked ones again")}</button>}
            {!running && rows.length > 0 && <button type="button" className="btn-quiet" onClick={() => setConfirmExport(true)}>{t("Xuất CSV", "Export CSV")}</button>}
          </div>
          {confirmExport && (
            <div className="mt-3">
              <Alert tone="warn" title={t("Tệp xuất có dữ liệu cá nhân", "The file contains personal data")}>
                {t("Tệp ghi họ tên và thông tin văn bằng của người khác. Chỉ lưu và chia sẻ đúng mục đích. Khoá giải mã của liên kết không được ghi vào tệp.",
                  "The file lists other people's names and credential details. Keep and share it only for its purpose. Link decryption keys are not written to it.")}
                <span className="mt-2 flex gap-2">
                  <button type="button" className="btn-secondary" onClick={download}>{t("Tải xuống", "Download")}</button>
                  <button type="button" className="btn-quiet" onClick={() => setConfirmExport(false)}>{t("Huỷ", "Cancel")}</button>
                </span>
              </Alert>
            </div>
          )}
          <ul className="mt-4 border-t border-rule">
            {shown.slice(cur * PAGE_SIZE, (cur + 1) * PAGE_SIZE).map(({ row, token, id }) => (
              <li key={id} className="flex flex-wrap items-start gap-3 border-b border-rule py-3 last:border-b-0">
                <span className="w-8 shrink-0 text-muted tabular-nums">{row.n}</span>
                <Badge tone={TONE[row.group]}>{BULK_GROUPS[row.group][lang]}</Badge>
                <div className="min-w-0 flex-1 break-words">
                  <p className="font-semibold">{row.holder || rowTitle(row, lang) || rowStatus(row, lang)}</p>
                  <p className="text-sm text-muted">
                    {[row.holder ? rowTitle(row, lang) : "", row.issuer ?? "", token ? `…/verify/${token.slice(0, 8)}…` : ""].filter(Boolean).join(" · ")}
                  </p>
                  {row.group !== "passed" && <p className="text-sm">{[row.status ? rowStatus(row, lang) : "", rowDetail(row, lang)].filter(Boolean).join(": ")}</p>}
                  {rowNotes(row, lang) && <p className="text-sm italic text-muted">{rowNotes(row, lang)}</p>}
                </div>
              </li>
            ))}
          </ul>
          <Pager page={cur} pages={pages} hasNext={cur < pages - 1} onPage={setPage} />
        </Section>
      )}
    </div>
  );
}
