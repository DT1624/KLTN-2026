import { useMemo, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, type EffectiveStatus } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useTitle } from "../hooks/useTitle";
import { openVault } from "../lib/vault";
import { openRecord } from "../lib/vcStore";
import { chainViews, statusReader, type PresentItem } from "../lib/verify";
import { buildAnswer, lookupAsker, type AskerInfo, type SelectDisclosure } from "../lib/vpAnswer";
import { decodeRequest, parseRequestLink, REQUEST_PATH, requestProblem, sealAnswer, type SignedRequest } from "../lib/vpRequest";
import { maskLabel } from "../lib/constants";
import { fieldLabel, vaultTitle } from "../lib/vcDisplay";
import type { UnlockedWallet } from "../lib/wallet";
import { PAGE_SIZE } from "../lib/pageSize";
import { issuerKeysOf, MAX_SHARE_VCS, statusOfMeta } from "./Holder";
import { Alert, Empty, Mono, Row, Section, Spinner, StatusBadge } from "../components/ui";
import Pager from "../components/Pager";
import QrScanner from "../components/QrScanner";

/** Trang người học mở một yêu cầu xác minh (từ mã QR hoặc liên kết). Nội dung yêu cầu nằm sau dấu #, máy chủ không thấy. */
export default function AnswerRequest() {
  useTitle("Trả lời yêu cầu xác minh");
  const { hash } = useLocation();
  const code = hash.startsWith("#r=") ? hash.slice(3) : "";
  const parsed = useMemo(() => {
    if (!code) return null;
    try { return { signed: decodeRequest(code) }; } catch (e) { return { error: (e as Error).message }; }
  }, [code]);

  return (
    <div className="max-w-4xl space-y-6">
      <header>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">Trả lời yêu cầu xác minh</h1>
        <p className="mt-2 text-muted max-w-prose">
          Xem ai đang hỏi và hỏi gì, rồi tự chọn văn bằng để gửi. Chỉ bên hỏi mở được trả lời của bạn.
        </p>
      </header>
      {parsed && "error" in parsed && <Alert tone="bad" title="Không đọc được yêu cầu">{parsed.error}</Alert>}
      {parsed && "signed" in parsed
        // key: mở yêu cầu khác trong cùng trang thì bỏ hết lựa chọn của yêu cầu trước.
        ? <RequestView key={code} signed={parsed.signed!} returnTo={`${REQUEST_PATH}${hash}`} />
        : <OpenRequest />}
    </div>
  );
}

function OpenRequest() {
  const nav = useNavigate();
  const [text, setText] = useState("");
  const [err, setErr] = useState("");
  const [scanning, setScanning] = useState(false);
  const go = (code: string) => nav(`${REQUEST_PATH}#r=${code}`);
  return (
    <section className="sheet p-5">
      <form className="flex flex-col sm:flex-row sm:items-end gap-3" onSubmit={(e) => {
        e.preventDefault();
        try { go(parseRequestLink(text)); } catch (e2) { setErr((e2 as Error).message); }
      }}>
        <div className="flex-1 min-w-0">
          <label className="label" htmlFor="vpr-link">Liên kết yêu cầu</label>
          <input id="vpr-link" className="input hex" value={text} onChange={(e) => { setText(e.target.value); setErr(""); }} placeholder="…/request#r=…" />
        </div>
        <button className="btn-primary" disabled={text.trim() === ""}>Mở yêu cầu</button>
        <button type="button" className="btn-secondary" onClick={() => setScanning(true)}>Quét mã QR</button>
      </form>
      {err && <div className="mt-4"><Alert tone="bad">{err}</Alert></div>}
      {scanning && (
        <QrScanner parse={parseRequestLink} hint="Đưa mã QR của bên xác minh vào khung hình."
          onClose={() => setScanning(false)} onResult={(c) => { setScanning(false); go(c); }} />
      )}
    </section>
  );
}

function RequestView({ signed, returnTo }: { signed: SignedRequest; returnTo: string }) {
  const { wallet } = useWallet();
  const { req } = signed;
  // Tính một lần lúc mở: hết hạn giữa chừng không được đè lên thông báo "đã gửi"; buildAnswer vẫn kiểm lại trước khi ký.
  const [problem] = useState(() => requestProblem(signed));
  // DID và tên chỉ tra khi chữ ký đúng: yêu cầu giả thì DID trong đó không có nghĩa.
  const asker = useQuery({
    queryKey: ["vp-asker", req.aud],
    queryFn: () => lookupAsker(req.aud, chainViews()),
    enabled: problem === null, staleTime: 60_000, retry: false,
  });
  const [confirmed, setConfirmed] = useState(false);
  if (problem) return <Alert tone={problem.code === "expired" ? "warn" : "bad"} title="Không trả lời được yêu cầu này">{problem.text}</Alert>;

  const known = Boolean(asker.data?.name);
  return (
    <>
      <Section title="Ai đang hỏi">
        <dl className="space-y-3">
          {known && <Row label="Đơn vị"><strong>{asker.data!.name}</strong>{asker.data!.code ? ` · mã ${asker.data!.code}` : ""}</Row>}
          <Row label="DID"><Mono value={req.aud} truncate={false} /></Row>
        </dl>
        <div className="mt-4">{asker.data ? <AskerNote info={asker.data} /> : <p className="text-sm text-muted">Đang tra bên hỏi trên chuỗi…</p>}</div>
      </Section>
      <Section title="Họ muốn xem gì">
        <dl className="space-y-3">
          <Row label="Loại văn bằng">{req.types ? maskLabel(req.types.reduce((m, b) => m | b, 0)) : "Loại nào cũng được"}</Row>
          {req.fields && <Row label="Thuộc tính">{req.fields.map(fieldLabel).join(", ")}</Row>}
          {req.note && <Row label="Lời nhắn của bên hỏi"><span className="break-words">{req.note}</span></Row>}
          <Row label="Hạn trả lời">{new Date(req.exp * 1000).toLocaleString("vi-VN")}</Row>
        </dl>
      </Section>
      {!wallet ? (
        <Section title="Mở ví để trả lời" description="Bạn cần mở ví để chọn văn bằng và ký. Xong bạn sẽ quay lại đúng yêu cầu này.">
          <div className="flex flex-wrap gap-3">
            <Link className="btn-primary" to="/wallet" state={{ returnTo }}>Mở hoặc tạo ví</Link>
          </div>
        </Section>
      ) : (
        <AnswerForm wallet={wallet} signed={signed} ready={asker.data !== undefined}
          confirm={known ? undefined : { checked: confirmed, set: setConfirmed }} />
      )}
    </>
  );
}

/** Người học phải thấy rõ mức tin được của bên hỏi: có tên đã kiểm, chỉ có DID, hay DID không hoạt động. */
function AskerNote({ info }: { info: AskerInfo }) {
  if (info.name) return <Alert tone="ok">Tên lấy từ chứng thư phê duyệt đã đối chiếu với chuỗi. Vẫn nên chắc chắn đây là bên bạn đang làm việc.</Alert>;
  return (
    <Alert tone="warn" title="Không xác định được bên hỏi là ai">
      {info.didActive === true ? "DID này có trên chuỗi nhưng không phải đơn vị được phê duyệt nên không có tên để kiểm."
        : info.didActive === false ? "DID này chưa đăng ký hoặc không còn hoạt động trên chuỗi."
          : "Không đọc được chuỗi để kiểm DID này."}{" "}
      Hãy đối chiếu DID ở trên với DID trên màn hình của bên đang hỏi bạn. Ai đó có thể chuyển tiếp yêu cầu của người khác.
    </Alert>
  );
}

function AnswerForm({ wallet, signed, ready, confirm, select }: {
  wallet: UnlockedWallet; signed: SignedRequest;
  /** Đã tra xong bên hỏi. */
  ready: boolean;
  /** Có khi không biết tên bên hỏi: người học phải tự xác nhận đã đối chiếu DID rồi mới gửi được. */
  confirm?: { checked: boolean; set: (v: boolean) => void };
  /** Điểm nối cho tiết lộ chọn lọc: bớt thuộc tính trước khi ký. Không truyền ⇒ gửi nguyên văn bằng. */
  select?: SelectDisclosure;
}) {
  const { req } = signed;
  const vault = useMemo(() => openVault(wallet), [wallet]);
  const [picked, setPicked] = useState<string[]>([]);
  const [page, setPage] = useState(0);
  const local = useQuery({ queryKey: ["vault", "holder", wallet.address], queryFn: () => vault.list("holder"), retry: false });
  const matching = (local.data ?? []).filter((r) => !req.types || req.types.includes(r.meta.vcType));
  const pages = Math.max(1, Math.ceil(matching.length / PAGE_SIZE));
  const cur = Math.min(page, pages - 1);
  const shown = matching.slice(cur * PAGE_SIZE, (cur + 1) * PAGE_SIZE);
  const ids = shown.map((r) => r.vcId).join(",");

  const opened = useQuery({
    queryKey: ["vp-answer", "opened", ids, wallet.address],
    queryFn: async () => new Map(await Promise.all(shown.map(async (r) => {
      try { const o = await openRecord(r, wallet); return [r.vcId, o.problems.length === 0 ? o.plain : null] as const; }
      catch { return [r.vcId, null] as const; }
    }))),
    enabled: shown.length > 0, staleTime: Infinity,
  });
  const statuses = useQuery({
    queryKey: ["vp-answer", "status", ids],
    queryFn: async () => {
      const views = chainViews(), read = statusReader(views);
      return new Map(await Promise.all(shown.map(async (r) =>
        [r.vcId, await statusOfMeta(r.meta, views, read).catch((): EffectiveStatus => "unknown")] as const)));
    },
    enabled: shown.length > 0, staleTime: 30_000,
  });

  const send = useMutation({
    mutationFn: async () => {
      const recs = matching.filter((r) => picked.includes(r.vcId));
      const items: PresentItem[] = await Promise.all(recs.map(async (r) => {
        const o = await openRecord(r, wallet);
        if (o.problems.length > 0) throw new Error(`Văn bằng lỗi, không gửi được: ${o.problems.join("; ")}`);
        return { vcId: r.vcId, plain: o.plain, meta: r.meta };
      }));
      const payload = buildAnswer(wallet, items, await issuerKeysOf(recs.map((r) => r.meta.issuerAddress)), signed, { select });
      await api.postAnonymous(`/vp-requests/${req.id}/answer`, { blob: await sealAnswer(payload, req) });
      return recs.length;
    },
  });

  if (send.isSuccess) {
    return (
      <div role="status"><Alert tone="ok" title="Đã gửi trả lời">
        {send.data} văn bằng đã được ký cho đúng yêu cầu này và mã hoá cho bên hỏi. Máy chủ xoá bản mã ngay khi họ nhận, hoặc khi yêu cầu hết hạn.{" "}
        <Link className="link" to="/holder">Về Văn bằng của tôi</Link>
      </Alert></div>
    );
  }
  if (local.isLoading) return <Spinner label="Đang mở két văn bằng trên thiết bị…" />;
  if (local.isError) return <Alert tone="bad" title="Thiết bị không cho lưu két">{(local.error as Error).message}</Alert>;
  if (matching.length === 0) {
    return (
      <Empty title={req.types ? "Két không có văn bằng thuộc loại được hỏi" : "Két trên thiết bị này chưa có văn bằng"}
        hint="Nếu văn bằng vừa được cấp, hãy mở Văn bằng của tôi để nhận vào két rồi quay lại."
        action={<Link className="btn-secondary" to="/holder">Văn bằng của tôi</Link>} />
    );
  }
  return (
    <Section title="Chọn văn bằng để gửi"
      description={req.fields && !select ? "Văn bằng được gửi nguyên vẹn, gồm cả những thuộc tính bên hỏi không nêu." : undefined}>
      <ul className="border-t border-rule">
        {shown.map((r) => {
          const st = statuses.data?.get(r.vcId) ?? "unknown";
          const plain = opened.data?.get(r.vcId) ?? null;
          const can = st === "active" && plain !== null;
          return (
            <li key={r.vcId} className="border-b border-rule py-3 last:border-b-0">
              <label className="flex items-start gap-3">
                <input type="checkbox" className="w-5 h-5 mt-0.5" disabled={!can || send.isPending} checked={picked.includes(r.vcId)}
                  onChange={(e) => setPicked((p) => (e.target.checked ? [...p, r.vcId] : p.filter((x) => x !== r.vcId)))} />
                <span className="min-w-0 flex-1">
                  <span className="font-semibold block">{vaultTitle(plain, r.meta.vcType)}</span>
                  <span className="text-sm text-muted block">Cấp ngày {new Date(r.meta.issuedAt).toLocaleDateString("vi-VN")}</span>
                </span>
                {statuses.isLoading ? <span className="text-sm text-muted">Đang kiểm…</span> : <StatusBadge status={st} />}
              </label>
            </li>
          );
        })}
      </ul>
      <Pager page={cur} pages={pages} hasNext={cur < pages - 1} onPage={setPage} />
      {!statuses.isFetching && [...(statuses.data?.values() ?? [])].includes("unknown") && (
        <button type="button" className="btn-quiet mt-3" onClick={() => void statuses.refetch()}>Kiểm lại trạng thái</button>
      )}
      <div className="mt-5 space-y-4">
        {confirm && (
          <label className="flex items-start gap-3">
            <input type="checkbox" className="w-5 h-5 mt-0.5" disabled={!ready} checked={confirm.checked} onChange={(e) => confirm.set(e.target.checked)} />
            <span>Tôi đã đối chiếu DID ở trên với bên đang hỏi tôi.</span>
          </label>
        )}
        {picked.length > MAX_SHARE_VCS && <Alert tone="bad">Mỗi lần gửi tối đa {MAX_SHARE_VCS} văn bằng.</Alert>}
        <button type="button" className="btn-primary" disabled={!ready || confirm?.checked === false || picked.length === 0 || picked.length > MAX_SHARE_VCS || send.isPending}
          onClick={() => send.mutate()}>
          {send.isPending ? "Đang ký và gửi…" : picked.length > 0 ? `Ký và gửi ${picked.length} văn bằng` : "Ký và gửi"}
        </button>
        {send.isError && <Alert tone="bad" title="Chưa gửi được">{(send.error as Error).message}</Alert>}
      </div>
    </Section>
  );
}
