import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuthorityRoot, useChainTx } from "../hooks/useChain";
import { ENTRY, VIEW, view, u64Arg, reasonLabel, isFunctionMissing } from "../lib/chain";
import { normAddress } from "../lib/didProfile";
import { Alert, Badge, Field } from "./ui";
import ReasonSelect from "./ReasonSelect";
import SuccessorNote from "./SuccessorNote";
import TxProgress, { SignSheet } from "./ChainTx";

interface Win { from: number; to: number; setBy: string; setAt: number; code: number }

// Giờ chuỗi có thể chậm hơn giờ máy vài giây mà hợp đồng đòi `từ <= bây giờ(chuỗi)`: lùi một khoảng an toàn.
const SKEW = 30;
const nowSec = () => Math.floor(Date.now() / 1000);
const fmt = (s: number) => new Date(s * 1000).toLocaleString("vi-VN");

/**
 * Cửa sổ bất tín nhiệm và đơn vị kế nhiệm của MỘT đơn vị cấp (module trust_window). Văn bằng neo trong một cửa sổ
 * bị bên xác minh báo "đơn vị cấp không được tin cậy khi cấp". Thêm cửa sổ: quản trị viên; đóng cửa sổ: chỉ root.
 * Gói chưa nâng cấp không có module này: ẩn khối, chỉ hiện một dòng.
 */
export default function TrustWindows({ issuer, label, knownName }: {
  issuer: string; label?: string | null;
  /** Tên theo địa chỉ từ danh sách trang gọi đã tải (không đọc thêm); không có thì chỉ hiện DID. */
  knownName?: (address: string) => string | undefined;
}) {
  const qc = useQueryClient();
  const tx = useChainTx();
  const callerIsRoot = useAuthorityRoot().data?.callerIsRoot ?? false;
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [code, setCode] = useState<number | null>(null);
  const [succ, setSucc] = useState("");
  const [last, setLast] = useState("");

  const info = useQuery({
    queryKey: ["admin", "trust-windows", issuer],
    retry: false,
    queryFn: async () => {
      try {
        const w = await view<unknown[]>(VIEW.getWindows, [issuer]);
        const s = await view<unknown[]>(VIEW.getSuccessor, [issuer]);
        const raw = Array.isArray(w) && Array.isArray(w[0]) ? (w[0] as Record<string, unknown>[]) : null;
        if (!raw || !Array.isArray(s)) throw new Error("Chuỗi trả về dữ liệu không đúng dạng");
        const wins: Win[] = raw.map((x) => ({
          from: Number(x.from), to: Number(x.to), setBy: String(x.set_by), setAt: Number(x.set_at), code: Number(x.reason_code),
        }));
        const successor = String(s[0] ?? "0x0");
        return { wins, successor: /^0x0*$/.test(successor) ? null : normAddress(successor) };
      } catch (e) {
        if (isFunctionMissing(e)) return "missing" as const;
        throw e;
      }
    },
  });

  if (info.isLoading) return null;
  if (info.data === "missing") return <p className="mt-4 text-sm text-muted">Gói hợp đồng hiện tại chưa hỗ trợ cửa sổ bất tín nhiệm.</p>;
  if (info.isError || !info.data) {
    return (
      <div className="mt-4"><Alert tone="warn" title="Không đọc được cửa sổ bất tín nhiệm">Chuỗi không trả lời lúc này, hãy mở lại sau.</Alert></div>
    );
  }
  const { wins, successor } = info.data;

  const parse = (v: string): number | null => (v === "" ? null : Math.floor(new Date(v).getTime() / 1000));
  const fromSec = from === "" ? nowSec() - SKEW : parse(from);
  const toSec = to === "" ? 0 : parse(to);
  const rangeErr = fromSec === null || Number.isNaN(fromSec) || (toSec !== null && Number.isNaN(toSec))
    ? "Ngày giờ không hợp lệ"
    : fromSec > nowSec() ? "Thời điểm bắt đầu không được ở tương lai"
      : toSec !== null && toSec !== 0 && toSec <= fromSec! ? "Thời điểm kết thúc phải sau thời điểm bắt đầu"
        : null;
  const succOk = /^0x[0-9a-fA-F]{1,64}$/.test(succ.trim());

  const done = () => qc.invalidateQueries({ queryKey: ["admin", "trust-windows", issuer] });
  const add = () => {
    if (rangeErr || code === null) return;
    setLast("Đã thêm cửa sổ bất tín nhiệm");
    void tx.run({
      fn: ENTRY.addWindow,
      args: [issuer, u64Arg(fromSec!), u64Arg(toSec ?? 0), code],
      index: async () => { setFrom(""); setTo(""); setCode(null); await done(); return true; },
    });
  };
  const close = (i: number, w: Win) => {
    setLast("Đã đóng cửa sổ bất tín nhiệm");
    void tx.run({
      fn: ENTRY.closeWindow,
      args: [issuer, u64Arg(i), u64Arg(Math.max(w.from + 1, nowSec() - SKEW))],
      index: async () => { await done(); return true; },
    });
  };
  const link = () => {
    if (!succOk) return;
    setLast("Đã liên kết đơn vị kế nhiệm");
    void tx.run({
      fn: ENTRY.linkSuccessor,
      args: [issuer, succ.trim()],
      index: async () => { setSucc(""); await done(); return true; },
    });
  };

  return (
    <div className="mt-5 border-t border-rule pt-4 space-y-4">
      <SuccessorNote address={successor} name={successor ? knownName?.(successor) : undefined} />
      <h4 className="text-base font-semibold">Cửa sổ bất tín nhiệm{label ? `: ${label}` : ""}</h4>
      <p className="text-sm text-muted max-w-prose">
        Văn bằng neo trong một cửa sổ bị bên xác minh báo đơn vị cấp không được tin cậy khi cấp. Tối đa 8 cửa sổ mỗi đơn vị.
      </p>
      {wins.length === 0 ? <p className="text-sm text-muted">Chưa có cửa sổ nào.</p> : (
        <ul className="space-y-2">
          {wins.map((w, i) => (
            <li key={i} className="flex flex-wrap items-center gap-2 text-sm">
              <span>{fmt(w.from)} đến {w.to === 0 ? "chưa đóng" : fmt(w.to)}</span>
              <Badge tone={w.to === 0 ? "warn" : "muted"}>{w.to === 0 ? "Đang mở" : "Đã đóng"}</Badge>
              <span className="text-muted">lý do: {reasonLabel(w.code)}</span>
              {callerIsRoot && w.to === 0 && (
                <button className="btn-secondary" type="button" disabled={tx.busy} onClick={() => close(i, w)}>Đóng cửa sổ</button>
              )}
            </li>
          ))}
        </ul>
      )}
      <SignSheet tx={tx}>
        <div className="space-y-4">
          <div className="grid sm:grid-cols-2 gap-3">
            <Field label="Từ (để trống là bây giờ)" value={from} onChange={setFrom} type="datetime-local" />
            <Field label="Đến (để trống là chưa đóng)" value={to} onChange={setTo} type="datetime-local" />
          </div>
          <ReasonSelect label="Lý do" value={code} onChange={setCode} />
          {rangeErr && <Alert tone="warn">{rangeErr}</Alert>}
          <button className="btn-secondary" type="button" disabled={tx.busy || !!rangeErr || code === null} onClick={add}>
            Ký và thêm cửa sổ
          </button>
          <div className="border-t border-rule pt-4 space-y-3">
            {!successor && <p className="text-sm text-muted">Đơn vị kế nhiệm: chưa có</p>}
            <Field label="Liên kết đơn vị kế nhiệm" value={succ} onChange={setSucc} mono placeholder="0x…" />
            <button className="btn-secondary" type="button" disabled={tx.busy || !succOk} onClick={link}>Ký và liên kết</button>
          </div>
          <TxProgress tx={tx} okTitle={last || "Đã ký"} />
        </div>
      </SignSheet>
    </div>
  );
}
