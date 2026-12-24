import { useId, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { api } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { usePairs } from "../hooks/usePairs";
import { useChainMode } from "../hooks/useChain";
import { checkRecipients, NO_CHAIN_CHECK } from "../lib/recipient";
import { isOle, isZip, readXlsx } from "../lib/xlsx";
import {
  batchKeys, boxIdOf, collectAnswers, createPairBatch, dropRow, linksCsv, MAX_PAIR_STUDENTS, PAIR_DAYS, pairsCsv,
  studentsFromRecords, studentsFromText, type PairApi, type PairBatch, type PairRow, type StudentList, type WalletCheck,
} from "../lib/pairing";
import { PAGE_SIZE } from "../lib/pageSize";
import Pager from "./Pager";
import { Alert, Empty, Mono, Section, Spinner } from "./ui";

const pairApi: PairApi = {
  read: (id, body) => api.postAnonymous(`/pairings/${id}/read`, body),
  close: (id, body) => api.postAnonymous(`/pairings/${id}/close`, body),
};
const checkWallets = (live: boolean): WalletCheck => async (rs) => (await checkRecipients(rs, live)).map((c) => (
  c.problem === NO_CHAIN_CHECK ? { problem: c.problem, unread: true } : c.problem !== null ? c : { problem: null, authKey: c.authKey }));

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
}

/** Đơn vị cấp phát liên kết cho từng mã sinh viên, nhận về ví do chính sinh viên ký, rồi dùng bảng ghép khi cấp văn bằng. */
export default function PairingPanel() {
  const { batches, table, save, error } = usePairs();
  return (
    <div className="space-y-6">
      <CreateBatch save={save} />
      {error && <Alert tone="bad" title="Không đọc được bảng ghép trên thiết bị">{error.message}</Alert>}
      {!batches && !error && <Spinner />}
      {table && table.conflicts.size > 0 && (
        <Alert tone="warn" title="Có cặp ghép mâu thuẫn">
          Một mã sinh viên ghép với hai ví, hoặc một ví ghép với hai mã sinh viên. Các dòng này không được tự điền khi cấp; hãy hỏi lại
          sinh viên rồi bỏ cặp sai.
        </Alert>
      )}
      {batches?.length === 0 && <Empty title="Chưa có đợt ghép nào" hint="Tạo đợt đầu tiên ở trên, rồi gửi mỗi sinh viên một liên kết." />}
      {batches?.map((b) => <BatchCard key={b.id} batch={b} conflicts={table!.conflicts} save={save} />)}
      {table && table.pairs.size > 0 && (
        <Section title="Bảng ghép" description="Dùng được ngay khi nhập danh sách cấp văn bằng: tệp chỉ cần cột Mã sinh viên.">
          <div className="flex flex-wrap items-center gap-3">
            <button type="button" className="btn-secondary" onClick={() => download("bang-ghep-ma-sinh-vien.csv", pairsCsv(table))}>
              Tải bảng ghép ({table.pairs.size} mã)
            </button>
            <span className="text-sm text-muted">Bảng chỉ lưu trên thiết bị này; hãy tải về để giữ bản dự phòng.</span>
          </div>
        </Section>
      )}
    </div>
  );
}

function CreateBatch({ save }: { save: (b: PairBatch) => Promise<void> }) {
  const { wallet } = useWallet();
  const uid = useId();
  const [text, setText] = useState("");
  const [fromFile, setFromFile] = useState<{ name: string; list: StudentList } | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [days, setDays] = useState<number>(14);
  const list = fromFile?.list ?? (text.trim() ? studentsFromText(text) : null);
  const ready = !!list && list.problems.length === 0 && list.students.length > 0;
  const create = useMutation({
    mutationFn: async () => {
      const b = await createPairBatch(wallet!, list!.students, days, (body) => api.post<{ expiresAt: string }>("/issuer/pairings", body));
      await save(b);
      return b.rows.length;
    },
    onSuccess: () => { setText(""); setFromFile(null); },
  });
  const pick = async (f: File | undefined) => {
    setFileError(null);
    if (!f) return;
    try {
      if (f.size > 4 * 1024 * 1024) throw new Error("tệp quá lớn (tối đa 4 MB)");
      const bytes = new Uint8Array(await f.arrayBuffer());
      const l = isZip(bytes) || isOle(bytes)
        ? studentsFromRecords((await readXlsx(bytes)).find((s) => s.records.length > 0)?.records ?? [])
        : studentsFromText(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      setFromFile({ name: f.name, list: l });
    } catch (e) { setFromFile(null); setFileError(`Không đọc được tệp: ${(e as Error).message}`); }
  };
  return (
    <Section title="Tạo đợt ghép mới"
      description="Mỗi mã sinh viên có một liên kết riêng, dùng một lần. Gửi liên kết qua email trường: ai cầm liên kết thì ghép được ví, nên đừng gửi vào nhóm chung.">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
        <div>
          <label className="label" htmlFor={`${uid}-t`}>Mã sinh viên, mỗi dòng một mã</label>
          <textarea id={`${uid}-t`} className="input" rows={5} value={text} disabled={!!fromFile} placeholder={"22020001\n22020002"}
            onChange={(e) => { setText(e.target.value); create.reset(); }} />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-sm" htmlFor={`${uid}-f`}>hoặc chọn tệp Excel, CSV có cột Mã sinh viên</label>
          <input id={`${uid}-f`} type="file" accept=".xlsx,.csv,text/csv" onChange={(e) => { create.reset(); void pick(e.target.files?.[0]); e.target.value = ""; }} />
          {fromFile && <><span className="text-sm">Tệp <strong>{fromFile.name}</strong></span>
            <button type="button" className="btn-quiet" onClick={() => setFromFile(null)}>Bỏ tệp</button></>}
        </div>
        {fileError && <Alert tone="bad">{fileError}</Alert>}
        {list && list.problems.length > 0 && (
          <Alert tone="bad" title="Danh sách chưa dùng được">
            <ul className="list-disc pl-5">{list.problems.slice(0, 20).map((p) => <li key={p}>{p}</li>)}</ul>
            {list.problems.length > 20 && <p>và {list.problems.length - 20} lỗi khác.</p>}
          </Alert>
        )}
        <div>
          <label className="label" htmlFor={`${uid}-d`}>Hạn của liên kết</label>
          <select id={`${uid}-d`} className="input sm:max-w-xs" value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {PAIR_DAYS.map((d) => <option key={d} value={d}>{d} ngày</option>)}
          </select>
        </div>
        <button className="btn-primary" disabled={!wallet || !ready || create.isPending}>
          {create.isPending ? "Đang tạo liên kết…" : `Tạo ${ready ? list!.students.length : ""} liên kết`.replace("  ", " ")}
        </button>
        <p className="text-sm text-muted">Tối đa {MAX_PAIR_STUDENTS} mã mỗi đợt. Mã sinh viên không gửi lên máy chủ.</p>
        {create.isError && <Alert tone="bad" title="Chưa tạo được đợt ghép">{create.error.message}</Alert>}
        {create.isSuccess && <Alert tone="ok" title={`Đã tạo ${create.data} liên kết`}>Tải danh sách liên kết ở đợt bên dưới rồi gửi cho sinh viên.</Alert>}
      </form>
    </Section>
  );
}

const STATE: Record<PairRow["state"], string> = { wait: "Chưa trả lời", paired: "Đã ghép", bad: "Trả lời hỏng", off: "Đã huỷ" };

function BatchCard({ batch, conflicts, save }: { batch: PairBatch; conflicts: Set<string>; save: (b: PairBatch) => Promise<void> }) {
  const { live } = useChainMode();
  const [page, setPage] = useState(0);
  const n = (s: PairRow["state"]) => batch.rows.filter((r) => r.state === s).length;
  const expired = Date.now() >= batch.exp * 1000;
  const collect = useMutation({ mutationFn: () => collectAnswers(batch, pairApi, checkWallets(live), save) });
  const drop = useMutation({
    mutationFn: async (r: PairRow) => {
      // Đóng hộp trên dịch vụ trước: huỷ mà hộp còn mở thì người cầm liên kết vẫn nộp được.
      if (r.state === "wait") await pairApi.close(batch.id, { readSecret: batchKeys(batch.seed).readSecret, ids: [boxIdOf(r.code)] });
      await save(dropRow(batch, r.code));
    },
  });
  const busy = collect.isPending || drop.isPending;
  const pages = Math.max(1, Math.ceil(batch.rows.length / PAGE_SIZE)), cur = Math.min(page, pages - 1);
  return (
    <Section title={`Đợt ngày ${new Date(batch.createdAt).toLocaleString("vi-VN")}`}
      description={`${batch.rows.length} mã: ${n("paired")} đã ghép, ${n("wait")} chưa trả lời${n("bad") ? `, ${n("bad")} hỏng` : ""}${n("off") ? `, ${n("off")} đã huỷ` : ""}. ${expired ? "Đã hết hạn" : "Hạn"} ${new Date(batch.exp * 1000).toLocaleString("vi-VN")}.`}>
      <div className="flex flex-wrap gap-3">
        <button type="button" className="btn-primary" disabled={busy || n("wait") === 0} onClick={() => collect.mutate()}>
          {collect.isPending ? "Đang nhận và kiểm…" : "Nhận trả lời mới"}
        </button>
        <button type="button" className="btn-secondary" disabled={n("wait") === 0 || expired}
          onClick={() => download(`lien-ket-ghep-vi-${new Date(batch.createdAt).toISOString().slice(0, 10)}.csv`, linksCsv(batch, window.location.origin))}>
          Tải danh sách liên kết ({n("wait")})
        </button>
      </div>
      <div className="mt-4 space-y-3" aria-live="polite">
        {collect.isError && <Alert tone="bad" title="Chưa nhận được trả lời">{collect.error.message}</Alert>}
        {drop.isError && <Alert tone="bad" title="Chưa huỷ được">{drop.error.message}</Alert>}
        {collect.isSuccess && (
          <Alert tone={collect.data.bad || collect.data.unread ? "warn" : "ok"}
            title={collect.data.paired ? `Đã ghép thêm ${collect.data.paired} mã sinh viên` : "Chưa có cặp ghép mới"}>
            {collect.data.bad > 0 && <p>{collect.data.bad} trả lời không dùng được; lý do ghi ở từng dòng. Hãy tạo liên kết mới cho các mã này.</p>}
            {collect.data.unread > 0 && <p>{collect.data.unread} trả lời chưa kiểm được vì chuỗi không trả lời. Trả lời vẫn còn, hãy bấm nhận lại sau.</p>}
          </Alert>
        )}
      </div>
      <div className="mt-4 overflow-x-auto">
        <table className="table">
          <thead><tr><th>Mã sinh viên</th><th>Tình trạng</th><th>Địa chỉ ví</th><th></th></tr></thead>
          <tbody>
            {batch.rows.slice(cur * PAGE_SIZE, (cur + 1) * PAGE_SIZE).map((r) => (
              <tr key={r.code}>
                <td>{r.student}</td>
                <td className={r.state === "bad" || conflicts.has(r.code) ? "text-son" : r.state === "paired" ? "" : "text-muted"}>
                  {conflicts.has(r.code) ? "Mâu thuẫn, cần chọn lại" : STATE[r.state]}{r.why ? `: ${r.why}` : ""}
                </td>
                <td>{r.state === "paired" && r.address ? <Mono value={r.address} /> : "—"}</td>
                <td className="text-right">
                  {(r.state === "wait" || r.state === "paired") && (
                    <button type="button" className="btn-quiet" disabled={busy} aria-label={`${r.state === "wait" ? "Huỷ liên kết" : "Bỏ ghép"} ${r.student}`}
                      onClick={() => drop.mutate(r)}>{r.state === "wait" ? "Huỷ liên kết" : "Bỏ ghép"}</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={cur} pages={pages} hasNext={cur < pages - 1} onPage={setPage} />
    </Section>
  );
}
