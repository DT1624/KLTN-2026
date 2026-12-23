import { useId, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { CHAIN } from "../lib/chain";
import { encodeMultisigInnerPayload } from "../lib/bcs";
import { VC_TYPES } from "../lib/constants";
import { buildApprovalVc } from "../lib/approvalVc";
import { MS_ENTRY } from "../lib/councilChain";
import { FormError, fullFn, templateOf, TEMPLATES, type FieldDef, type Proposal } from "../lib/council";
import { useWallet } from "../hooks/useWallet";
import { useChainTx } from "../hooks/useChain";
import { Alert, Field, Req } from "./ui";
import ReasonSelect from "./ReasonSelect";
import TxProgress, { SignSheet } from "./ChainTx";

export interface CouncilDraft { key: string; values: Record<string, string>; n: number }

/** Một ô nhập theo kiểu của mẫu đề xuất. */
function FieldInput({ f, value, onChange }: { f: FieldDef; value: string; onChange: (v: string) => void }) {
  const id = "cf-" + useId();
  switch (f.kind) {
    case "reason":
      return <ReasonSelect label={f.label} value={value === "" ? null : Number(value)} onChange={(c) => onChange(c === null ? "" : String(c))} />;
    case "datetime":
      return <Field label={f.label} value={value} onChange={onChange} type="datetime-local" required={f.required} />;
    case "indices":
      return (
        <div>
          <label className="label" htmlFor={id}>{f.label}{f.required && <> <Req /></>}</label>
          <textarea id={id} className="input hex" rows={3} value={value} onChange={(e) => onChange(e.target.value)} />
        </div>
      );
    case "mask": {
      const mask = Number(value || 32);
      return (
        <fieldset>
          <legend className="label">{f.label}</legend>
          <ul className="mt-1 space-y-2">
            {VC_TYPES.map((t) => (
              <li key={t.bit}>
                <label className="flex items-center gap-2 min-h-[44px]">
                  {/* Bit uỷ quyền luôn bật: mẫu này chỉ dành cho phê duyệt có quyền uỷ quyền. */}
                  <input type="checkbox" disabled={t.bit === 32} checked={(mask & t.bit) !== 0}
                    onChange={(e) => onChange(String(e.target.checked ? mask | t.bit : mask & ~t.bit))} />
                  {t.label}
                </label>
              </li>
            ))}
          </ul>
        </fieldset>
      );
    }
    default:
      return <Field label={f.label} value={value} onChange={onChange} mono={f.kind === "address" || f.kind === "hash"}
        required={f.required} placeholder={f.kind === "address" || f.kind === "hash" ? "0x…" : undefined} />;
  }
}

/**
 * Biểu mẫu tạo đề xuất theo mẫu. `multisig` có ⇒ `create_transaction` (người tạo tự tính 1 phiếu, thực thi ở hàng đợi);
 * `multisig` null ⇒ root còn là ví đơn: ký và thực hiện trực tiếp, rồi ghi chỉ mục với giao dịch đó.
 */
export default function CouncilForm({ multisig, allowed, draft, onCreated }: {
  multisig: string | null;
  allowed: string[];
  draft: CouncilDraft | null;
  onCreated?: () => void;
}) {
  const { wallet } = useWallet();
  const qc = useQueryClient();
  const tx = useChainTx();
  const keys = TEMPLATES.filter((t) => allowed.includes(t.key));
  const [key, setKey] = useState(draft && allowed.includes(draft.key) ? draft.key : keys[0]?.key ?? "");
  const [values, setValues] = useState<Record<string, string>>(draft && draft.key === key ? draft.values : {});
  const [err, setErr] = useState("");
  const [building, setBuilding] = useState(false);
  const [last, setLast] = useState("");
  const selId = "cf-sel-" + useId();
  const t = templateOf(key);
  if (!t) return <Alert tone="warn">Không có việc nào để đề xuất.</Alert>;

  const submit = async () => {
    if (!wallet) return;
    setErr(""); setLast("");
    let p: Proposal;
    setBuilding(true);
    try {
      p = await t.build(values, {
        now: Math.floor(Date.now() / 1000),
        // Chứng thư uỷ quyền do ví người tạo đề xuất ký (xem ghi chú ở báo cáo: người phê duyệt trên chuỗi là địa chỉ multisig).
        approval: async (i) => {
          const { doc, hash } = buildApprovalVc({
            wallet, subjectAddress: i.address, subjectDid: `did:vnu:${i.address}`,
            vcTypeMask: i.mask, expiresAt: i.expiresAt, name: i.name, code: i.code,
            approvedAt: new Date().toISOString(),
            // Hội đồng: người phê duyệt trên chuỗi là địa chỉ multisig, nên issuer của chứng thư phải là DID đó.
            ...(multisig ? { issuerAddress: multisig } : {}),
          });
          const { cid } = await api.post<{ cid: string }>("/ipfs/pin", { json: doc, name: `delegation-${i.address.slice(0, 10)}` });
          return { cid, hash };
        },
      });
    } catch (e) {
      setErr(e instanceof FormError ? e.message : `Không dựng được đề xuất: ${(e as Error).message}`);
      return;
    } finally {
      setBuilding(false);
    }
    const fn = fullFn(CHAIN.contract, p.fn);
    const done = () => {
      setValues({});
      void qc.invalidateQueries({ queryKey: ["council"] });
      void qc.invalidateQueries({ queryKey: ["authority"] });
      void qc.invalidateQueries({ queryKey: ["admin"] });
      onCreated?.();
    };
    if (multisig) {
      let payload: string;
      try { payload = encodeMultisigInnerPayload(fn, p.args); } catch (e) { setErr((e as Error).message); return; }
      setLast("Đã tạo đề xuất (tính 1 phiếu thuận của bạn)");
      void tx.run({ fn: MS_ENTRY.create, args: [multisig, payload], index: async () => { done(); return true; } });
      return;
    }
    setLast("Đã thực hiện");
    void tx.run({
      fn, args: p.args,
      index: async (out) => {
        const s = p.service;
        let r: unknown = null;
        if (s) {
          try { r = await api.post(s.path, s.body(out.hash)); } catch (e) {
            throw new Error(`Giao dịch đã chạy trên chuỗi (${out.hash}) nhưng ghi chỉ mục lỗi: ${(e as Error).message}. Không ký lại.`);
          }
        }
        done();
        return r;
      },
    });
  };

  return (
    <SignSheet tx={tx}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <div>
          <label className="label" htmlFor={selId}>Việc cần làm</label>
          <select id={selId} className="input" value={key}
            onChange={(e) => { setKey(e.target.value); setValues({}); setErr(""); tx.reset(); }}>
            {keys.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}
          </select>
          {t.hint && <p className="text-sm text-muted mt-1">{t.hint}</p>}
        </div>
        {t.fields.map((f) => (
          <FieldInput key={`${t.key}-${f.name}`} f={f} value={values[f.name] ?? (f.kind === "mask" ? "32" : "")}
            onChange={(v) => setValues((s) => ({ ...s, [f.name]: v }))} />
        ))}
        {err && <Alert tone="bad" title="Chưa gửi được">{err}</Alert>}
        <button className="btn-primary" disabled={tx.busy || building}>
          {building ? "Đang chuẩn bị…" : multisig ? "Ký và tạo đề xuất" : "Ký và thực hiện (ví đơn)"}
        </button>
        <TxProgress tx={tx} okTitle={last || "Đã ký"} />
      </form>
    </SignSheet>
  );
}
