import { useCallback, useEffect, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import QRCode from "qrcode";
import { api, ApiError } from "../lib/api";
import type { UnlockedWallet } from "../lib/wallet";
import { chainViews, verifyPayload, type SharePayload } from "../lib/verify";
import { markSeen } from "../lib/vpSeen";
import { ISSUABLE_VC_TYPES, maskLabel } from "../lib/constants";
import { fieldLabel } from "../lib/vcDisplay";
import {
  buildRequestLink, clearPending, createRequest, loadPending, MAX_NOTE_LEN, openAnswer, pollDelay, REQUEST_TTLS,
  REQUESTABLE_FIELDS, keysOfPending, requestKeys, savePending, serverNow, storeAnswer, ANSWER_GRACE_MS,
  conditionOk, CONDITION_OP, describeCondition, MAX_CONDITIONS, MAX_ISSUERS, MAX_MAJOR_CODES, MIN_GRAD_YEAR,
  type Condition, type ConditionField, type PendingRequest, type ReceivedAnswer, type VpAnswerBlob, type VpRequest,
} from "../lib/vpRequest";
import { CLASSIFICATION_RANKS, formatGpa, gpaTo100, sortClassifications } from "../lib/catalog";
import { EACH_TYPE_NOTE, fieldsOfType, matchRequest, requiredFields } from "../lib/requestMatch";
import { ClientResult, type VerifyResult } from "../pages/Verify";
import RequestMatch from "./RequestMatch";
import { Alert, Field, Mono, Row, Section, Spinner } from "./ui";

interface Active { pending: PendingRequest; req: VpRequest }
/** Trả lời đã mở: giữ bản rõ trong bộ nhớ của trang để kiểm lại với chuỗi khi nút không trả lời. */
interface Answered { req: VpRequest; payload: SharePayload; received: ReceivedAnswer; result: VerifyResult }

const isRecord = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const mmss = (ms: number) => { const s = Math.max(0, Math.ceil(ms / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };
/** Dài hơn nhịp 1 giây của đồng hồ tự khoá ví (useWallet). */
const SEEN_AFTER_MS = 1500;
const toggle = <T,>(xs: T[], x: T, on: boolean) => (on ? [...xs, x] : xs.filter((y) => y !== x));

/** Dòng điều kiện đang soạn: `a` là giá trị (hoặc năm bắt đầu), `b` là năm kết thúc. */
interface CondDraft { field: ConditionField; a: string; b: string }
const COND_LABEL: Record<ConditionField, string> = {
  issuer: "Đơn vị cấp", majorCode: "Mã ngành", classification: "Xếp loại từ mức", graduationYear: "Năm tốt nghiệp", gpa: "GPA từ",
};
const tokens = (s: string) => s.split(/[\s,;]+/).filter((x) => x !== "");

/** Đổi các dòng đang soạn thành điều kiện; trả lỗi bằng tiếng Việt cho dòng đầu tiên sai. Dòng để trống hẳn bị bỏ qua. */
function draftsToConditions(drafts: CondDraft[]): { conds: Condition[]; error: string | null } {
  const conds: Condition[] = [];
  for (const [i, d] of drafts.entries()) {
    if (d.a.trim() === "" && d.b.trim() === "") continue;
    const n = `Điều kiện ${i + 1} (${COND_LABEL[d.field]})`;
    const c = ((): unknown => {
      switch (d.field) {
        case "issuer": return { field: d.field, op: CONDITION_OP.issuer, value: tokens(d.a) };
        case "majorCode": return { field: d.field, op: CONDITION_OP.majorCode, value: tokens(d.a) };
        case "classification": return { field: d.field, op: CONDITION_OP.classification, value: d.a.trim() };
        case "graduationYear": return { field: d.field, op: CONDITION_OP.graduationYear, value: [Number(d.a), Number(d.b === "" ? d.a : d.b)] };
        case "gpa": return { field: d.field, op: CONDITION_OP.gpa, value: gpaTo100(d.a) };
      }
    })();
    if (!conditionOk(c)) {
      return { conds: [], error: `${n} chưa hợp lệ. ${
        d.field === "issuer" ? `Nhập 1 đến ${MAX_ISSUERS} DID đơn vị cấp, đúng dạng did:vnu:0x… (64 ký tự hex), cách nhau bằng dấu cách.`
          : d.field === "majorCode" ? `Nhập 1 đến ${MAX_MAJOR_CODES} mã ngành, mỗi mã đúng 7 chữ số, không trùng.`
            : d.field === "classification" ? "Chọn một mức xếp loại."
              : d.field === "gpa" ? "Nhập điểm theo thang 4, từ 0 đến 4, tối đa hai chữ số thập phân (ví dụ 3,07)."
              : `Nhập hai năm nguyên từ ${MIN_GRAD_YEAR} đến năm sau, năm đầu không lớn hơn năm cuối.`}` };
    }
    conds.push(c);
  }
  if (conds.length > MAX_CONDITIONS) return { conds: [], error: `Tối đa ${MAX_CONDITIONS} điều kiện.` };
  return { conds, error: null };
}

/** Chạy bộ xác minh sẵn có, thêm ngữ cảnh yêu cầu: bản trình bày phải đáp ứng đúng yêu cầu này. */
async function check(wallet: UnlockedWallet, req: VpRequest, payload: SharePayload, received: ReceivedAnswer): Promise<Answered> {
  const client = await verifyPayload(payload, chainViews({ crossCheck: true }), undefined,
    { verifierDid: wallet.did, request: { ...req, receivedAt: received.at, inTime: received.inTime } });
  return {
    req, payload, received,
    result: { client, server: null, serverErr: null, legacy: false, vp: payload.vp, evidence: payload.evidence, holderPublicKeyHex: payload.holderPublicKeyHex },
  };
}

/** Bên xác minh: tạo yêu cầu, chờ trả lời, hiện báo cáo. Phần giữ trên thiết bị xoá khi đã thấy kết quả, huỷ, tự tay khoá ví hoặc hết hạn. */
export default function VerifyRequestPanel({ wallet }: { wallet: UnlockedWallet }) {
  const [active, setActive] = useState<Active | null>(() => loadPending(sessionStorage, wallet.address));
  const [answered, setAnswered] = useState<Answered | null>(null);
  /** Mã yêu cầu đã có kết quả trên màn hình nhưng có thể chưa ai nhìn thấy. */
  const [ended, setEnded] = useState<string | null>(null);
  const [opening, setOpening] = useState(false);
  const [notice, setNotice] = useState<{ tone: "warn" | "bad"; text: string } | null>(null);
  const verdictRef = useRef<HTMLHeadingElement>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  const finish = useCallback((id: string, msg: { tone: "warn" | "bad"; text: string } | null) => {
    setEnded(id);
    setActive(null);
    setNotice(msg);
  }, []);

  // Chỉ xoá khỏi thiết bị khi kết quả đã vẽ lúc tab đang hiện: ví tự khoá khi tab ẩn thì trang bị gỡ, mở ví lại phải còn để hiện.
  // Vừa quay lại tab thì chờ thêm một nhịp: ví quá giờ có thể khoá ngay lúc đó.
  useEffect(() => {
    if (!ended) return;
    const clear = () => { if (loadPending(sessionStorage, wallet.address)?.req.id === ended) clearPending(sessionStorage, wallet.address); };
    if (!document.hidden) { clear(); return; }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const onVisible = () => { clearTimeout(timer); if (!document.hidden) timer = setTimeout(clear, SEEN_AFTER_MS); };
    document.addEventListener("visibilitychange", onVisible);
    return () => { clearTimeout(timer); document.removeEventListener("visibilitychange", onVisible); };
  }, [ended, wallet.address]);

  const open = useCallback(async ({ pending, req }: Active) => {
    const got = pending.answer!;
    const { epkPriv } = requestKeys(wallet, pending.seed);
    setOpening(true);
    try {
      let p: Record<string, unknown>;
      try {
        p = await openAnswer(got.blob, req, epkPriv);
        if (p.v !== 2 || !isRecord(p.vp) || !Array.isArray(p.evidence)) throw new Error();
      } catch {
        if (mounted.current) finish(req.id, { tone: "bad", text: "Đã nhận một trả lời nhưng không mở được: nội dung bị hỏng hoặc không dành cho yêu cầu này. Hãy tạo yêu cầu mới." });
        return;
      }
      const r = await check(wallet, req, p as unknown as SharePayload, got);
      if (!mounted.current) return; // rời trang khi đang kiểm: giữ trả lời trên thiết bị để lần mở sau hiện lại
      markSeen(wallet.address, req.nonce, got.at);
      setAnswered(r);
      finish(req.id, null);
    } catch (e) {
      if (mounted.current) finish(req.id, { tone: "bad", text: `Không kiểm được trả lời: ${(e as Error).message}` });
    } finally {
      setOpening(false);
    }
  }, [wallet, finish]);

  return (
    <div className="space-y-6">
      {active ? (
        <Waiting active={active} wallet={wallet} opening={opening} onAnswer={open} onEnd={(n) => finish(active.req.id, n)} />
      ) : (
        <RequestForm wallet={wallet} onCreated={(a) => { setAnswered(null); setNotice(null); setActive(a); }} />
      )}
      {notice && <div role="status"><Alert tone={notice.tone}>{notice.text}</Alert></div>}
      {answered && (
        <AnswerReport answered={answered} verdictRef={verdictRef}
          onRecheck={() => check(wallet, answered.req, answered.payload, answered.received)
            .then((r) => setAnswered((cur) => (cur === answered ? r : cur)))} />
      )}
    </div>
  );
}

function RequestForm({ wallet, onCreated }: { wallet: UnlockedWallet; onCreated: (a: Active) => void }) {
  const [types, setTypes] = useState<number[]>([]);
  const [fields, setFields] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const [ttl, setTtl] = useState<number>(REQUEST_TTLS[1]);
  const [drafts, setDrafts] = useState<CondDraft[]>([]);
  const cond = draftsToConditions(drafts);
  // Mức xếp loại chọn được lấy từ hằng cố định: chỉ giá trị có trong hằng mới so được (máy chủ không quyết định thứ bậc).
  const ranks = sortClassifications(CLASSIFICATION_RANKS);
  const needed = requiredFields({ fields, conditions: cond.conds });
  const impossible = types.length > 0 ? needed.filter((f) => !types.some((t) => fieldsOfType(t).includes(f))) : [];
  const setDraft = (i: number, patch: Partial<CondDraft>) => setDrafts((p) => p.map((d, j) => (j === i ? { ...d, ...patch } : d)));

  const create = useMutation({
    mutationFn: async () => {
      if (cond.error) throw new Error(cond.error);
      const pending = await createRequest(wallet, { types, fields, conditions: cond.conds, note, ttlSeconds: ttl },
        (body) => api.post<{ expiresAt: string }>("/vp-requests", body));
      savePending(sessionStorage, wallet.address, pending);
      const a = loadPending(sessionStorage, wallet.address);
      if (!a) throw new Error("Trình duyệt không cho lưu khoá tạm của yêu cầu. Hãy cho phép lưu dữ liệu rồi thử lại.");
      return a;
    },
    onSuccess: onCreated,
  });

  const box = (key: string | number, label: string, on: boolean, set: (v: boolean) => void) => (
    <label key={key} className="flex items-center gap-2">
      <input type="checkbox" className="w-5 h-5" checked={on} onChange={(e) => set(e.target.checked)} />
      <span>{label}</span>
    </label>
  );

  return (
    <Section title="Yêu cầu người học gửi văn bằng"
      description="Người học quét mã, thấy DID của bạn và nội dung bạn hỏi, rồi ký bản trình bày cho đúng yêu cầu này. Máy chủ không đọc được yêu cầu lẫn trả lời.">
      <form className="space-y-5" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
        <fieldset>
          <legend className="label">Loại văn bằng (không chọn: loại nào cũng được)</legend>
          <div className="flex flex-wrap gap-x-6 gap-y-2">
            {ISSUABLE_VC_TYPES.map((t) => box(t.bit, t.label, types.includes(t.bit), (v) => setTypes((p) => toggle(p, t.bit, v))))}
          </div>
          <p className="mt-2 text-sm text-muted">{EACH_TYPE_NOTE}</p>
        </fieldset>
        <details>
          <summary className="cursor-pointer text-sm font-semibold">Thuộc tính muốn xem{fields.length > 0 ? ` (${fields.length})` : " (tuỳ chọn)"}</summary>
          <div className="mt-3 grid sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {REQUESTABLE_FIELDS.map((f) => box(f, fieldLabel(f), fields.includes(f), (v) => setFields((p) => toggle(p, f, v))))}
          </div>
          {impossible.length > 0 && (
            <p className="mt-3 text-sm text-son">Loại văn bằng đã chọn không có: {impossible.map(fieldLabel).join(", ")}. Yêu cầu này sẽ không thể được đáp ứng đủ.</p>
          )}
        </details>
        {fields.length === 0 && cond.conds.length === 0 && (
          <p className="text-sm text-muted">Không chọn thuộc tính nào thì bạn chỉ biết loại văn bằng, đơn vị cấp và hiệu lực; không thấy họ tên.</p>
        )}
        <fieldset>
          <legend className="label">Điều kiện về giá trị (tuỳ chọn)</legend>
          <p className="text-sm text-muted mb-3">
            Ví dụ "xếp loại từ Giỏi trở lên". Mọi điều kiện phải đạt trên cùng một văn bằng. Với xếp loại và GPA, bạn chỉ cần biết đạt hay không đạt mức
            đã đặt (bảng điểm cấp trước đây thì người học phải cho xem điểm thật); với mã ngành và năm tốt nghiệp, người học phải cho xem giá trị thật.
          </p>
          <ul className="space-y-3">
            {drafts.map((d, i) => (
              <li key={i} className="flex flex-wrap items-end gap-3">
                <div>
                  <label className="label" htmlFor={`vpr-c-f${i}`}>Trường</label>
                  <select id={`vpr-c-f${i}`} className="input" value={d.field}
                    onChange={(e) => setDraft(i, { field: e.target.value as ConditionField, a: "", b: "" })}>
                    {(Object.keys(COND_LABEL) as ConditionField[]).map((f) => <option key={f} value={f}>{COND_LABEL[f]}</option>)}
                  </select>
                </div>
                {d.field === "classification" ? (
                  <div>
                    <label className="label" htmlFor={`vpr-c-a${i}`}>Mức tối thiểu</label>
                    <select id={`vpr-c-a${i}`} className="input" value={d.a} onChange={(e) => setDraft(i, { a: e.target.value })}>
                      <option value="">Chọn mức</option>
                      {ranks.map((r) => <option key={r.value} value={r.value}>{r.value}</option>)}
                    </select>
                  </div>
                ) : d.field === "graduationYear" ? (
                  <>
                    <div className="w-28">
                      <label className="label" htmlFor={`vpr-c-a${i}`}>Từ năm</label>
                      <input id={`vpr-c-a${i}`} className="input" inputMode="numeric" value={d.a} placeholder="2020" onChange={(e) => setDraft(i, { a: e.target.value })} />
                    </div>
                    <div className="w-28">
                      <label className="label" htmlFor={`vpr-c-b${i}`}>Đến năm</label>
                      <input id={`vpr-c-b${i}`} className="input" inputMode="numeric" value={d.b} placeholder="2025" onChange={(e) => setDraft(i, { b: e.target.value })} />
                    </div>
                  </>
                ) : d.field === "gpa" ? (
                  <div className="w-28">
                    <label className="label" htmlFor={`vpr-c-a${i}`}>Thang 4</label>
                    <input id={`vpr-c-a${i}`} className="input" inputMode="decimal" value={d.a} placeholder="3,20" onChange={(e) => setDraft(i, { a: e.target.value })} />
                  </div>
                ) : (
                  <div className="flex-1 min-w-[16rem]">
                    <label className="label" htmlFor={`vpr-c-a${i}`}>
                      {d.field === "issuer" ? `DID đơn vị cấp (tối đa ${MAX_ISSUERS}, cách nhau bằng dấu cách)` : `Mã ngành 7 chữ số (tối đa ${MAX_MAJOR_CODES}, cách nhau bằng dấu cách)`}
                    </label>
                    <input id={`vpr-c-a${i}`} className="input hex" value={d.a} placeholder={d.field === "issuer" ? "did:vnu:0x…" : "7480201 7480101"}
                      onChange={(e) => setDraft(i, { a: e.target.value })} />
                  </div>
                )}
                <button type="button" className="btn-quiet" onClick={() => setDrafts((p) => p.filter((_, j) => j !== i))}>Xoá dòng</button>
              </li>
            ))}
          </ul>
          {drafts.length < MAX_CONDITIONS && (
            <button type="button" className="btn-secondary mt-3" onClick={() => setDrafts((p) => [...p, { field: "classification", a: "", b: "" }])}>Thêm điều kiện</button>
          )}
          {cond.error ? <p className="mt-3 text-sm text-son" role="status">{cond.error}</p>
            : cond.conds.length > 0 && <p className="mt-3 text-sm text-muted">{cond.conds.map((c) => describeCondition(c)).join("; ")}.</p>}
        </fieldset>
        <Field label={`Lời nhắn cho người học (tuỳ chọn, tối đa ${MAX_NOTE_LEN} ký tự)`} value={note}
          onChange={(v) => setNote(v.slice(0, MAX_NOTE_LEN))} placeholder="Ví dụ: hồ sơ tuyển dụng đợt 2" />
        <div className="max-w-xs">
          <label className="label" htmlFor="vpr-ttl">Thời hạn</label>
          <select id="vpr-ttl" className="input" value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
            {REQUEST_TTLS.map((s) => <option key={s} value={s}>{s === 3600 ? "1 giờ" : `${s / 60} phút`}</option>)}
          </select>
        </div>
        <button className="btn-primary" disabled={create.isPending || cond.error !== null}>{create.isPending ? "Đang tạo…" : "Tạo yêu cầu"}</button>
        {create.isError && <Alert tone="bad" title="Chưa tạo được yêu cầu">{(create.error as Error).message}</Alert>}
      </form>
    </Section>
  );
}

function Waiting({ active, wallet, opening, onAnswer, onEnd }: {
  active: Active; wallet: UnlockedWallet; opening: boolean;
  onAnswer: (a: Active) => Promise<void>; onEnd: (n: { tone: "warn" | "bad"; text: string } | null) => void;
}) {
  const { pending, req } = active;
  const link = buildRequestLink(location.origin, pending.code);
  const [now, setNow] = useState(Date.now());
  const left = req.exp * 1000 - serverNow(pending, now);
  const [copyMsg, setCopyMsg] = useState("");
  const [pollErr, setPollErr] = useState("");
  const linkRef = useRef<HTMLInputElement>(null);
  const cb = useRef({ onAnswer, onEnd });
  cb.current = { onAnswer, onEnd };
  const qr = useQuery({
    queryKey: ["vp-request-qr", link],
    queryFn: () => QRCode.toDataURL(link, { width: 640, margin: 2, errorCorrectionLevel: "L" }),
    staleTime: Infinity, gcTime: 0,
  });

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  // Tự nhận trả lời cho tới khi có trả lời hoặc máy chủ báo hết hạn (410): máy chủ mới biết có trả lời nộp sát hạn hay không.
  // Tab ẩn thì ngừng hỏi, hiện lại thì hỏi ngay.
  useEffect(() => {
    const keys = keysOfPending(wallet, active);
    if (!keys) { cb.current.onEnd({ tone: "bad", text: "Khoá ví đã đổi từ khi tạo yêu cầu nên không mở được trả lời nữa. Hãy tạo yêu cầu mới." }); return; }
    if (pending.answer) { void cb.current.onAnswer(active); return; }
    const { readSecret } = keys;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let busy = false, done = false;
    const started = performance.now();
    const untilExpiry = () => req.exp * 1000 - serverNow(pending);
    const end = (n: { tone: "warn" | "bad"; text: string }) => { if (!done) { done = true; cb.current.onEnd(n); } };
    const expired = () => end({ tone: "warn", text: "Yêu cầu đã hết hạn mà chưa có trả lời. Hãy tạo yêu cầu mới." });
    /** Trả lời đã nằm trên thiết bị (vừa nhận, hoặc lượt hỏi của lần mở trang trước nhận được). */
    const deliver = (): boolean => {
      const a = loadPending(sessionStorage, wallet.address);
      if (done || a?.req.id !== req.id || !a.pending.answer) return false;
      done = true;
      void cb.current.onAnswer(a);
      return true;
    };
    const poll = async () => {
      clearTimeout(timer);
      if (busy || done || deliver()) return;
      busy = true;
      try {
        const r = await api.postAnonymous<{ blob: VpAnswerBlob | null; inTime: boolean }>(`/vp-requests/${req.id}/read`, { readSecret });
        setPollErr("");
        if (r.blob) {
          // Máy chủ đã xoá bản của nó: cất ngay xuống thiết bị rồi mới mở, kể cả khi trang vừa bị rời đi.
          const answer: ReceivedAnswer = { blob: r.blob, at: serverNow(pending), inTime: r.inTime === true };
          storeAnswer(sessionStorage, wallet.address, req.id, answer);
          // Thiết bị không cất được (kho bị chặn, sát mép ân hạn): đây là bản duy nhất, mở thẳng từ bộ nhớ.
          if (!deliver() && !done) { done = true; void cb.current.onAnswer({ pending: { ...pending, answer }, req }); }
          return;
        }
      } catch (e) {
        const s = e instanceof ApiError ? e.status : 0;
        if (s === 410) { expired(); return; }
        if (s === 404) {
          // Có thể lượt hỏi của lần mở trang trước vừa lấy trả lời: chờ nó cất xong rồi mới kết luận.
          await new Promise((ok) => setTimeout(ok, 1500));
          if (deliver()) return;
          if (untilExpiry() <= 0) { expired(); return; }
        }
        if (s === 403 || s === 404) { end({ tone: "bad", text: "Yêu cầu không còn trên máy chủ. Hãy tạo yêu cầu mới." }); return; }
        if (untilExpiry() < -ANSWER_GRACE_MS) { expired(); return; }
        setPollErr("Chưa hỏi được máy chủ, đang thử lại.");
      } finally {
        busy = false;
      }
      const left = untilExpiry() + 500;
      const wait = pollDelay(performance.now() - started, document.hidden);
      if (!done) timer = setTimeout(() => { void poll(); }, left > 0 ? Math.min(wait, left) : wait);
    };
    const onVisible = () => { if (!document.hidden) void poll(); };
    document.addEventListener("visibilitychange", onVisible);
    // Hoãn một nhịp để lần dựng thử của React StrictMode không tự lấy mất trả lời (đọc xong là máy chủ xoá).
    timer = setTimeout(() => { void poll(); }, 300);
    return () => { done = true; clearTimeout(timer); document.removeEventListener("visibilitychange", onVisible); };
    // Chỉ theo địa chỉ ví: useWallet thay đối tượng ví khi đồng bộ vai trò, khoá vẫn vậy.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, pending, req, wallet.address]);

  if (opening || pending.answer) return <Section title="Đã nhận trả lời"><Spinner label="Đang giải mã và đối chiếu với sổ đăng ký trên chuỗi…" /></Section>;
  return (
    <Section title="Yêu cầu đang chờ trả lời" description="Cho người học quét mã này, hoặc gửi liên kết. Mỗi yêu cầu nhận đúng một trả lời.">
      <div className="grid md:grid-cols-[minmax(0,320px)_minmax(0,1fr)] gap-6">
        <div>
          {qr.data && <img src={qr.data} alt="Mã QR của yêu cầu xác minh" className="w-full max-w-[320px] border border-rule rounded-sheet" />}
        </div>
        <div className="space-y-4 min-w-0">
          <p role="timer" className="text-lg">{left > 0 ? <>Còn <strong className="tabular-nums">{mmss(left)}</strong></> : "Đã hết hạn, đang hỏi máy chủ lần cuối…"}</p>
          <dl className="space-y-3">
            <Row label="DID của bạn (người học sẽ thấy)"><Mono value={req.aud} truncate={false} /></Row>
            <Row label="Loại văn bằng">{req.types ? maskLabel(req.types.reduce((m, b) => m | b, 0)) : "Loại nào cũng được"}</Row>
            {req.fields && <Row label="Thuộc tính muốn xem">{req.fields.map(fieldLabel).join(", ")}</Row>}
            {req.conditions && <Row label="Điều kiện">{req.conditions.map((c) => describeCondition(c)).join("; ")}</Row>}
            {req.note && <Row label="Lời nhắn"><span className="break-words">{req.note}</span></Row>}
          </dl>
          <input ref={linkRef} readOnly className="input hex" value={link} aria-label="Liên kết yêu cầu xác minh"
            onFocus={(e) => e.currentTarget.select()} />
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn-secondary" onClick={() => {
              const manual = () => { linkRef.current?.focus(); setCopyMsg("Không sao chép tự động được, hãy nhấn Ctrl+C hoặc giữ để sao chép."); };
              if (!navigator.clipboard?.writeText) { manual(); return; }
              navigator.clipboard.writeText(link).then(() => setCopyMsg("Đã sao chép"), manual);
            }}>Sao chép liên kết</button>
            <button type="button" className="btn-secondary" onClick={() => onEnd({ tone: "warn", text: "Đã huỷ yêu cầu: phần dùng để mở trả lời đã bị xoá khỏi thiết bị, không ai mở được trả lời gửi sau đó." })}>Huỷ yêu cầu</button>
          </div>
          <p aria-live="polite" className="text-sm text-muted">{copyMsg}</p>
          <p role="status" className="text-sm text-muted">{pollErr || "Đang chờ người học trả lời. Cứ để trang này mở; bạn chuyển sang tab khác vẫn nhận được."}</p>
        </div>
      </div>
    </Section>
  );
}

function AnswerReport({ answered, verdictRef, onRecheck }: {
  answered: Answered; verdictRef: React.RefObject<HTMLHeadingElement>; onRecheck: () => Promise<void>;
}) {
  const { req, result } = answered;
  const client = result.client!;
  const recheck = useMutation({ mutationFn: onRecheck });
  useEffect(() => { verdictRef.current?.focus(); }, [answered, verdictRef]);
  return (
    <div className="space-y-6" aria-live="polite">
      <RequestMatch match={matchRequest(req, client, result.vp)} />
      {/* Nói rõ mức tin: bằng chứng là mật mã tự ghép, chưa được bên ngoài rà soát. */}
      {[...new Set(Object.values(client.gpaProofsByVcId ?? {}).flat().filter((p) => p.ok).map((p) => p.t))].map((t) => (
        <Alert key={t} tone="warn" title="Thử nghiệm">
          Người học gửi bằng chứng GPA từ {formatGpa(t)} mà không gửi điểm, và bằng chứng đã kiểm đúng. Cách chứng minh này đang thử nghiệm.
        </Alert>
      ))}
      <ClientResult result={result} verdictRef={verdictRef} />
      {client.overallValid === null && (
        <button type="button" className="btn-secondary" disabled={recheck.isPending} onClick={() => recheck.mutate()}>
          {recheck.isPending ? "Đang kiểm lại…" : "Kiểm lại với chuỗi"}
        </button>
      )}
    </div>
  );
}
