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
  REQUESTABLE_FIELDS, savePending, type PendingRequest, type VpAnswerBlob, type VpRequest,
} from "../lib/vpRequest";
import { EACH_TYPE_NOTE, fieldsOfType, matchRequest } from "../lib/requestMatch";
import { ClientResult, type VerifyResult } from "../pages/Verify";
import RequestMatch from "./RequestMatch";
import { Alert, Field, Mono, Row, Section, Spinner } from "./ui";

interface Active { pending: PendingRequest; req: VpRequest }
/** Trả lời đã mở: giữ bản rõ trong bộ nhớ của trang để kiểm lại với chuỗi khi nút không trả lời. */
interface Answered { req: VpRequest; payload: SharePayload; receivedAt: number; result: VerifyResult }

const isRecord = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const mmss = (ms: number) => { const s = Math.max(0, Math.ceil(ms / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };
const toggle = <T,>(xs: T[], x: T, on: boolean) => (on ? [...xs, x] : xs.filter((y) => y !== x));

/** Chạy bộ xác minh sẵn có, thêm ngữ cảnh yêu cầu: bản trình bày phải đáp ứng đúng yêu cầu này. */
async function check(wallet: UnlockedWallet, req: VpRequest, payload: SharePayload, receivedAt: number): Promise<Answered> {
  const client = await verifyPayload(payload, chainViews(), undefined, { verifierDid: wallet.did, request: { ...req, receivedAt } });
  return {
    req, payload, receivedAt,
    result: { client, server: null, serverErr: null, legacy: false, vp: payload.vp, evidence: payload.evidence, holderPublicKeyHex: payload.holderPublicKeyHex },
  };
}

/** Bên xác minh: tạo yêu cầu, chờ trả lời, hiện báo cáo. Khoá tạm và bí mật đọc chỉ nằm trên thiết bị này, xoá khi xong hoặc hết hạn. */
export default function VerifyRequestPanel({ wallet }: { wallet: UnlockedWallet }) {
  const [active, setActive] = useState<Active | null>(() => loadPending(sessionStorage, wallet.address));
  const [answered, setAnswered] = useState<Answered | null>(null);
  const [opening, setOpening] = useState(false);
  const [notice, setNotice] = useState<{ tone: "warn" | "bad"; text: string } | null>(null);
  const verdictRef = useRef<HTMLHeadingElement>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  const finish = useCallback((msg: { tone: "warn" | "bad"; text: string } | null) => {
    clearPending(sessionStorage, wallet.address);
    setActive(null);
    setNotice(msg);
  }, [wallet.address]);

  const open = useCallback(async ({ pending, req }: Active) => {
    const { blob, at } = pending.answer!;
    setOpening(true);
    try {
      let p: Record<string, unknown>;
      try {
        p = await openAnswer(blob, req, pending.epkPriv);
        if (p.v !== 2 || !isRecord(p.vp) || !Array.isArray(p.evidence)) throw new Error();
      } catch {
        finish({ tone: "bad", text: "Đã nhận một trả lời nhưng không mở được: nội dung bị hỏng hoặc không dành cho yêu cầu này. Hãy tạo yêu cầu mới." });
        return;
      }
      const r = await check(wallet, req, p as unknown as SharePayload, at);
      if (!mounted.current) return; // rời trang khi đang kiểm: giữ trả lời trên thiết bị để lần mở sau hiện lại
      markSeen(wallet.address, req.nonce, at);
      setAnswered(r);
      finish(null);
    } catch (e) {
      finish({ tone: "bad", text: `Không kiểm được trả lời: ${(e as Error).message}` });
    } finally {
      setOpening(false);
    }
  }, [wallet, finish]);

  return (
    <div className="space-y-6">
      {active ? (
        <Waiting active={active} wallet={wallet} opening={opening} onAnswer={open} onEnd={finish} />
      ) : (
        <RequestForm wallet={wallet} onCreated={(a) => { setAnswered(null); setNotice(null); setActive(a); }} />
      )}
      {notice && <div role="status"><Alert tone={notice.tone}>{notice.text}</Alert></div>}
      {answered && (
        <AnswerReport answered={answered} verdictRef={verdictRef}
          onRecheck={() => check(wallet, answered.req, answered.payload, answered.receivedAt).then(setAnswered)} />
      )}
    </div>
  );
}

function RequestForm({ wallet, onCreated }: { wallet: UnlockedWallet; onCreated: (a: Active) => void }) {
  const [types, setTypes] = useState<number[]>([]);
  const [fields, setFields] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const [ttl, setTtl] = useState<number>(REQUEST_TTLS[1]);
  const impossible = types.length > 0 ? fields.filter((f) => !types.some((t) => fieldsOfType(t).includes(f))) : [];

  const create = useMutation({
    mutationFn: async () => {
      const pending = await createRequest(wallet, { types, fields, note, ttlSeconds: ttl },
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
        <Field label={`Lời nhắn cho người học (tuỳ chọn, tối đa ${MAX_NOTE_LEN} ký tự)`} value={note}
          onChange={(v) => setNote(v.slice(0, MAX_NOTE_LEN))} placeholder="Ví dụ: hồ sơ tuyển dụng đợt 2" />
        <div className="max-w-xs">
          <label className="label" htmlFor="vpr-ttl">Thời hạn</label>
          <select id="vpr-ttl" className="input" value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
            {REQUEST_TTLS.map((s) => <option key={s} value={s}>{s === 3600 ? "1 giờ" : `${s / 60} phút`}</option>)}
          </select>
        </div>
        <button className="btn-primary" disabled={create.isPending}>{create.isPending ? "Đang tạo…" : "Tạo yêu cầu"}</button>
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

  // Tự nhận trả lời: giãn cách theo pollDelay, dừng khi tab ẩn (hiện lại thì hỏi ngay), khi hết hạn và khi đã có trả lời.
  useEffect(() => {
    if (pending.answer) { void cb.current.onAnswer(active); return; }
    let timer: ReturnType<typeof setTimeout> | undefined;
    let busy = false, done = false;
    const started = performance.now();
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
      if (busy || done || document.hidden || deliver()) return;
      if (Date.now() >= req.exp * 1000) { expired(); return; }
      busy = true;
      try {
        const r = await api.postAnonymous<{ blob: VpAnswerBlob | null }>(`/vp-requests/${req.id}/read`, { readSecret: pending.readSecret });
        setPollErr("");
        if (r.blob) {
          // Máy chủ đã xoá bản của nó: cất ngay xuống thiết bị rồi mới mở, kể cả khi trang vừa bị rời đi.
          savePending(sessionStorage, wallet.address, { ...pending, answer: { blob: r.blob, at: Date.now() } });
          deliver();
          return;
        }
      } catch (e) {
        const s = e instanceof ApiError ? e.status : 0;
        if (s === 410) { expired(); return; }
        if (s === 404) {
          // Có thể lượt hỏi của lần mở trang trước vừa lấy trả lời: chờ nó cất xong rồi mới kết luận.
          await new Promise((ok) => setTimeout(ok, 1500));
          if (deliver()) return;
        }
        if (s === 403 || s === 404) { end({ tone: "bad", text: "Yêu cầu không còn trên máy chủ. Hãy tạo yêu cầu mới." }); return; }
        setPollErr("Chưa hỏi được máy chủ, đang thử lại.");
      } finally {
        busy = false;
      }
      if (!done) timer = setTimeout(() => { void poll(); }, pollDelay(performance.now() - started));
    };
    const onVisible = () => { if (!document.hidden) void poll(); };
    document.addEventListener("visibilitychange", onVisible);
    // Hoãn một nhịp để lần dựng thử của React StrictMode không tự lấy mất trả lời (đọc xong là máy chủ xoá).
    timer = setTimeout(() => { void poll(); }, 300);
    return () => { done = true; clearTimeout(timer); document.removeEventListener("visibilitychange", onVisible); };
  }, [active, pending, req, wallet.address]);

  if (opening || pending.answer) return <Section title="Đã nhận trả lời"><Spinner label="Đang giải mã và đối chiếu với sổ đăng ký trên chuỗi…" /></Section>;
  return (
    <Section title="Yêu cầu đang chờ trả lời" description="Cho người học quét mã này, hoặc gửi liên kết. Mỗi yêu cầu nhận đúng một trả lời.">
      <div className="grid md:grid-cols-[minmax(0,320px)_minmax(0,1fr)] gap-6">
        <div>
          {qr.data && <img src={qr.data} alt="Mã QR của yêu cầu xác minh" className="w-full max-w-[320px] border border-rule rounded-sheet" />}
        </div>
        <div className="space-y-4 min-w-0">
          <p role="timer" className="text-lg">Còn <strong className="tabular-nums">{mmss(req.exp * 1000 - now)}</strong></p>
          <dl className="space-y-3">
            <Row label="DID của bạn (người học sẽ thấy)"><Mono value={req.aud} truncate={false} /></Row>
            <Row label="Loại văn bằng">{req.types ? maskLabel(req.types.reduce((m, b) => m | b, 0)) : "Loại nào cũng được"}</Row>
            {req.fields && <Row label="Thuộc tính muốn xem">{req.fields.map(fieldLabel).join(", ")}</Row>}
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
            <button type="button" className="btn-secondary" onClick={() => onEnd({ tone: "warn", text: "Đã huỷ yêu cầu: khoá mở trả lời đã bị xoá khỏi thiết bị, không ai mở được trả lời gửi sau đó." })}>Huỷ yêu cầu</button>
          </div>
          <p aria-live="polite" className="text-sm text-muted">{copyMsg}</p>
          <p role="status" className="text-sm text-muted">{pollErr || "Đang chờ người học trả lời. Giữ trang này mở."}</p>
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
      <ClientResult result={result} verdictRef={verdictRef} />
      {client.overallValid === null && (
        <button type="button" className="btn-secondary" disabled={recheck.isPending} onClick={() => recheck.mutate()}>
          {recheck.isPending ? "Đang kiểm lại…" : "Kiểm lại với chuỗi"}
        </button>
      )}
    </div>
  );
}
