import { useId, useMemo, useState } from "react";
import { CSV_MAX_BYTES, CSV_MAX_ROWS, csvTemplate, parseRecipientRecords, parseRecipientsCsv, xlsxTemplate } from "../lib/csvImport";
import { isOle, isZip, readXlsx, type Sheet } from "../lib/xlsx";
import { vcKindOf, type RecipientForm } from "../lib/vcBuild";
import type { CatalogView } from "../lib/catalog";
import { maskLabel } from "../lib/constants";
import { Alert } from "./ui";
import Pager from "./Pager";

const PAGE = 50;

/**
 * Nhập người nhận từ CSV hoặc Excel (.xlsx) vào lô đang soạn. Tệp được đọc và kiểm NGAY trong trình duyệt (không gửi lên máy chủ);
 * chỉ các dòng hợp lệ được đưa vào lô, dòng lỗi hiện kèm lý do để sửa tệp và chọn lại.
 * `existing` = các dòng đã có trong lô (để bắt trùng và tính chỗ còn lại); `onImport` nhận các dòng mới để nối vào.
 */
export default function CsvImport({ vcType, postgrad, catalog, existing, disabled, pairs, onImport }: {
  vcType: number; postgrad: boolean; catalog: CatalogView; existing: RecipientForm[]; disabled?: boolean;
  /** Bảng ghép mã sinh viên với ví: có thì tệp không cần cột địa chỉ và DID. */
  pairs?: Map<string, { address: string; did: string }>;
  onImport: (rows: RecipientForm[]) => void;
}) {
  const fileId = useId();
  const [file, setFile] = useState<{ name: string; text: string } | { name: string; sheets: Sheet[] } | null>(null);
  const [sheet, setSheet] = useState(0);
  const [readError, setReadError] = useState<string | null>(null);
  const [onlyBad, setOnlyBad] = useState(false);
  const [page, setPage] = useState(0);
  const [imported, setImported] = useState<number | null>(null);

  const result = useMemo(() => {
    if (file === null) return null;
    const o = { vcType, check: { postgrad, catalog }, existingAddresses: existing.map((r) => r.holderAddress), pairs };
    return "sheets" in file ? parseRecipientRecords(file.sheets[sheet]?.records ?? [], o) : parseRecipientsCsv(file.text, o);
  }, [file, sheet, vcType, postgrad, catalog, existing, pairs]);

  const good = result ? result.rows.filter((r) => r.problems.length === 0) : [];
  const room = Math.max(CSV_MAX_ROWS - existing.length, 0);
  const take = good.slice(0, room);
  const badCount = result ? result.rows.length - good.length : 0;
  const listed = useMemo(
    () => (result ? result.rows.filter((r) => !onlyBad || r.problems.length > 0) : []),
    [result, onlyBad]);
  const pages = Math.max(1, Math.ceil(listed.length / PAGE));
  const cur = Math.min(page, pages - 1);

  const pick = async (f: File | undefined) => {
    setReadError(null);
    setImported(null);
    setPage(0);
    setSheet(0);
    if (!f) { setFile(null); return; }
    if (f.size > CSV_MAX_BYTES) { setFile(null); setReadError(`Tệp quá lớn (${Math.ceil(f.size / 1024)} KB, tối đa ${CSV_MAX_BYTES / 1024} KB)`); return; }
    try {
      // Nhận dạng theo nội dung, không theo đuôi tệp.
      const bytes = new Uint8Array(await f.arrayBuffer());
      if (isZip(bytes) || isOle(bytes)) {
        const sheets = await readXlsx(bytes);
        // Mở sẵn trang tính đầu tiên có dữ liệu.
        setSheet(Math.max(0, sheets.findIndex((x) => x.records.length > 0)));
        setFile({ name: f.name, sheets });
        return;
      }
      const text = new TextDecoder().decode(bytes);
      if (text.includes("\ufffd")) {
        setFile(null);
        setReadError("Tệp không phải UTF-8 (có ký tự không đọc được). Hãy lưu lại ở dạng CSV UTF-8.");
        return;
      }
      setFile({ name: f.name, text });
    } catch (e) {
      setFile(null);
      setReadError(`Không đọc được tệp: ${(e as Error).message}`);
    }
  };

  const downloadTemplate = (excel: boolean) => {
    const sample = catalog.majors?.[0]?.code;
    const o = { postgrad, sampleMajorCode: sample };
    const blob = excel ? new Blob([xlsxTemplate(vcType, o)], { type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" })
      : new Blob([csvTemplate(vcType, o)], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `mau-nguoi-nhan-${vcKindOf(vcType)}.${excel ? "xlsx" : "csv"}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <fieldset className="min-w-0 border border-rule rounded-sheet p-4">
      <legend className="text-base font-semibold px-1">Nhập từ tệp Excel hoặc CSV</legend>
      <p className="text-sm text-muted max-w-prose">
        Mỗi dòng là một người nhận của loại <strong>{maskLabel(vcType)}</strong>; dòng đầu là tiêu đề cột. Nhận Excel (.xlsx)
        hoặc CSV UTF-8, tối đa {CSV_MAX_ROWS} dòng. Tệp được đọc ngay trên trình duyệt, không gửi lên máy chủ.
      </p>
      {!!pairs?.size && (
        <p className="mt-2 text-sm text-muted max-w-prose">
          Đã có {pairs.size} mã sinh viên ghép với ví: tệp có cột Mã sinh viên thì không cần cột địa chỉ ví và DID, hệ thống tự điền.
        </p>
      )}
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <label htmlFor={fileId} className="sr-only">Chọn tệp Excel hoặc CSV</label>
        <input id={fileId} type="file" accept=".xlsx,.csv,text/csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" disabled={disabled}
          onChange={(e) => { void pick(e.target.files?.[0]); e.target.value = ""; }} />
        <button type="button" className="btn-quiet" onClick={() => downloadTemplate(true)}>Tải Excel mẫu</button>
        <button type="button" className="btn-quiet" onClick={() => downloadTemplate(false)}>Tải CSV mẫu</button>
      </div>

      {readError && <div className="mt-3"><Alert tone="bad" title="Không nhập được tệp">{readError}</Alert></div>}

      {result && file && (
        <div className="mt-4 space-y-3">
          {"sheets" in file && file.sheets.length > 1 && (
            <div>
              <label className="label" htmlFor={`${fileId}-s`}>Trang tính</label>
              <select id={`${fileId}-s`} className="input" value={sheet} onChange={(e) => { setSheet(Number(e.target.value)); setPage(0); }}>
                {file.sheets.map((x, i) => <option key={i} value={i}>{x.name} ({x.records.length} dòng)</option>)}
              </select>
            </div>
          )}
          <p className="text-sm">
            Tệp <strong>{file.name}</strong>: {result.rows.length} dòng
            {result.rows.length > 0 && <>, <strong>{good.length} hợp lệ</strong>{badCount > 0 && <>, <strong className="text-son">{badCount} có lỗi</strong></>}</>}.
          </p>
          {result.general.length > 0 && (
            <Alert tone="bad" title="Tệp chưa dùng được">
              <ul className="list-disc pl-5">{result.general.map((m, i) => <li key={i}>{m}</li>)}</ul>
            </Alert>
          )}
          {result.warnings.map((m) => <p key={m} className="text-sm text-son" role="alert">{m}</p>)}
          {result.ignoredColumns.length > 0 && (
            <p className="text-sm text-muted">Cột bị bỏ qua (không thuộc loại văn bằng này): {result.ignoredColumns.join(", ")}.</p>
          )}

          {result.rows.length > 0 && (
            <>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="w-5 h-5" checked={onlyBad}
                  onChange={(e) => { setOnlyBad(e.target.checked); setPage(0); }} />
                Chỉ hiện dòng lỗi
              </label>
              <div className="overflow-x-auto">
                <table className="table">
                  <thead><tr><th>Dòng</th><th>Địa chỉ ví</th><th>Họ và tên</th><th>Tình trạng</th></tr></thead>
                  <tbody>
                    {listed.slice(cur * PAGE, (cur + 1) * PAGE).map((r) => (
                      <tr key={r.line}>
                        <td className="tabular-nums">{r.line}</td>
                        <td className="hex break-all">{r.form.holderAddress ? `${r.form.holderAddress.slice(0, 12)}…` : "—"}</td>
                        <td>{r.form.fullName || "—"}</td>
                        <td className={r.problems.length ? "text-son" : "text-muted"}>
                          {r.problems.length ? r.problems.join("; ") : "Hợp lệ"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager page={cur} pages={pages} hasNext={cur < pages - 1} onPage={setPage} />

              {good.length > room && (
                <p className="text-sm text-son" role="alert">
                  Lô còn chỗ cho {room} người nhận (đã có {existing.length}); chỉ {room} dòng hợp lệ đầu tiên được nhập.
                </p>
              )}
              <div className="flex flex-wrap items-center gap-3">
                <button type="button" className="btn-secondary" disabled={disabled || take.length === 0}
                  onClick={() => { onImport(take.map((r) => r.form)); setImported(take.length); setFile(null); }}>
                  Nhập {take.length} người nhận vào lô
                </button>
                {badCount > 0 && <span className="text-sm text-muted">Dòng lỗi bị bỏ qua; sửa tệp rồi chọn lại để nhập nốt.</span>}
              </div>
            </>
          )}
        </div>
      )}
      {imported !== null && !file && (
        <p className="mt-3 text-sm" role="status">Đã nhập {imported} người nhận vào lô; kiểm lại ở danh sách bên dưới.</p>
      )}
    </fieldset>
  );
}
