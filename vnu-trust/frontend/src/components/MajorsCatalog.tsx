import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useWallet } from "../hooks/useWallet";
import { useIssuerMajors } from "../hooks/useCatalog";
import { MAX_MAJORS, majorsProblem, saveMajors, type Major } from "../lib/catalog";
import { Alert, Section, Spinner } from "./ui";

/**
 * Danh mục ngành của đơn vị cấp: văn bằng chỉ chọn được mã ngành trong danh mục này.
 * Đây là dữ liệu chỉ mục công khai (không lên chuỗi, không ký giao dịch); lưu = thay TOÀN BỘ danh sách (PUT).
 */
export default function MajorsCatalog() {
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const q = useIssuerMajors(wallet?.address);
  // Bản đang soạn; null = chưa sửa gì (hiện đúng bản trên máy chủ).
  const [draft, setDraft] = useState<Major[] | null>(null);
  const rows = draft ?? q.data ?? [];
  const edit = (f: (r: Major[]) => Major[]) => setDraft(f(rows));
  const clean = rows.map((m) => ({ code: m.code.trim(), name: m.name.trim() }));
  const problem = majorsProblem(clean);
  const save = useMutation({
    mutationFn: () => saveMajors(clean),
    onSuccess: async () => {
      setDraft(null);
      await qc.invalidateQueries({ queryKey: ["catalog", "majors"] });
    },
  });

  return (
    <Section title="Danh mục ngành" className="mt-6"
      description={`Mã ngành đúng 7 chữ số, không trùng, tối đa ${MAX_MAJORS} ngành. Khi cấp văn bằng, mã ngành phải nằm trong danh mục này.`}>
      {q.isLoading && <Spinner />}
      {q.isError && <Alert tone="bad" title="Không đọc được danh mục ngành">{(q.error as Error).message}</Alert>}
      {q.isSuccess && (
        <div className="space-y-4">
          {rows.length === 0 && <p className="text-sm text-muted">Chưa có ngành nào. Thêm ngành rồi bấm Lưu danh mục.</p>}
          {rows.length > 0 && (
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>Mã ngành</th><th>Tên ngành</th><th></th></tr></thead>
                <tbody>
                  {rows.map((m, i) => (
                    <tr key={i}>
                      <td>
                        <input className="input hex" aria-label={`Mã ngành dòng ${i + 1}`} value={m.code} inputMode="numeric" maxLength={7}
                          onChange={(e) => edit((r) => r.map((x, j) => (j === i ? { ...x, code: e.target.value } : x)))} />
                      </td>
                      <td>
                        <input className="input" aria-label={`Tên ngành dòng ${i + 1}`} value={m.name} maxLength={200}
                          onChange={(e) => edit((r) => r.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))} />
                      </td>
                      <td className="text-right">
                        <button type="button" className="btn-quiet" onClick={() => edit((r) => r.filter((_, j) => j !== i))}>Xoá</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {draft && problem && <Alert tone="warn" title="Danh mục chưa hợp lệ">{problem}</Alert>}
          {save.isError && <Alert tone="bad" title="Không lưu được danh mục">{(save.error as Error).message}</Alert>}
          {save.isSuccess && !draft && <Alert tone="ok">Đã lưu danh mục ngành.</Alert>}
          <div className="flex flex-wrap gap-3">
            <button type="button" className="btn-secondary" disabled={rows.length >= MAX_MAJORS}
              onClick={() => edit((r) => [...r, { code: "", name: "" }])}>Thêm ngành</button>
            <button type="button" className="btn-primary" disabled={!draft || !!problem || save.isPending}
              onClick={() => save.mutate()}>{save.isPending ? "Đang lưu…" : "Lưu danh mục"}</button>
            {draft && <button type="button" className="btn-quiet" disabled={save.isPending} onClick={() => setDraft(null)}>Bỏ thay đổi</button>}
          </div>
        </div>
      )}
    </Section>
  );
}
