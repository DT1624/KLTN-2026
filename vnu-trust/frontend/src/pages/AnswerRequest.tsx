import { useMemo, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, type EffectiveStatus } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useTitle } from "../hooks/useTitle";
import { openPlains, usePickedPlains } from "../hooks/usePickedPlains";
import { openVault } from "../lib/vault";
import { openRecord } from "../lib/vcStore";
import { chainViews, type IssuerKeys } from "../lib/verify";
import { selectDisclosures } from "../lib/selectiveDisclosure";
import { answerGaps, askedNames, exactFields, gpaWay, localGpaClaims, sendsFlatGpa } from "../lib/requestMatch";
import { askedGpaMarks, buildAnswer, lookupAsker, rememberGpaMarks, requestedNames, type AskerInfo } from "../lib/vpAnswer";
import { formatGpa } from "../lib/catalog";
import { decodeRequest, describeCondition, parseRequestLink, REQUEST_PATH, requestProblem, sealAnswer, type SignedRequest } from "../lib/vpRequest";
import { maskLabel } from "../lib/constants";
import { fieldLabel, vaultTitle } from "../lib/vcDisplay";
import type { UnlockedWallet } from "../lib/wallet";
import { PAGE_SIZE } from "../lib/pageSize";
import { issuerKeysOf, MAX_SHARE_VCS, statusesOfRecords } from "./Holder";
import { Alert, Badge, Empty, Mono, Row, Section, Spinner, StatusBadge } from "../components/ui";
import Pager from "../components/Pager";
import DisclosurePicker from "../components/DisclosurePicker";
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
  const want = exactFields(req);
  // Mốc giờ lấy một lần lúc mở: hết hạn giữa chừng không được đè lên thông báo "đã gửi"; buildAnswer vẫn kiểm lại trước khi ký.
  const [openedAt] = useState(() => Date.now());
  // DID, tên và khoá hiện hành chỉ tra khi chữ ký đúng: yêu cầu giả thì DID trong đó không có nghĩa.
  const asker = useQuery({
    queryKey: ["vp-asker", req.aud],
    queryFn: () => lookupAsker(req.aud, chainViews()),
    enabled: requestProblem(signed, openedAt, null)?.code !== "signature", staleTime: 60_000, retry: false,
  });
  const [confirmed, setConfirmed] = useState(false);
  const problem = requestProblem(signed, openedAt, asker.data ? asker.data.authKey : null);
  // Hết hạn theo giờ máy này chỉ là cảnh báo (đồng hồ có thể lệch). Chưa kiểm được khoá bên hỏi thì chưa cho gửi, nhưng không nói là giả.
  const blocked = problem?.code === "owner" || problem?.code === "signature";
  const unverified = problem?.code === "unverified";
  if (blocked) return <Alert tone="bad" title="Không trả lời được yêu cầu này">{problem!.text}</Alert>;

  const known = Boolean(asker.data?.name);
  return (
    <>
      {problem?.code === "expired" && <Alert tone="warn" title="Yêu cầu có thể đã hết hạn">{problem.text}</Alert>}
      {unverified && asker.data && (
        <Alert tone="warn" title="Chưa kiểm được bên hỏi">
          {problem.text}
          <button type="button" className="btn-secondary mt-3" disabled={asker.isFetching} onClick={() => { void asker.refetch(); }}>Kiểm lại</button>
        </Alert>
      )}
      <Section title="Ai đang hỏi">
        <dl className="space-y-3">
          {known && <Row label="Đơn vị"><strong>{asker.data!.name}</strong>{asker.data!.code ? ` · mã ${asker.data!.code}` : ""}</Row>}
          <Row label="DID"><Mono value={req.aud} truncate={false} /></Row>
        </dl>
        <div className="mt-4">{asker.data ? <AskerNote info={asker.data} /> : <p className="text-sm text-muted">Đang tra bên hỏi trên chuỗi…</p>}</div>
      </Section>
      <Section title="Họ muốn xem gì">
        <dl className="space-y-3">
          <Row label="Loại văn bằng">
            {req.types ? maskLabel(req.types.reduce((m, b) => m | b, 0)) : "Loại nào cũng được"}
            {(req.types?.length ?? 0) > 1 && <span className="block text-sm text-muted">Cần đủ mỗi loại ít nhất một văn bằng.</span>}
          </Row>
          <Row label="Thuộc tính">{want.length > 0 ? want.map(fieldLabel).join(", ") : "Bên hỏi không nêu thuộc tính nào."}</Row>
          {req.conditions && (
            <Row label="Điều kiện">
              <ul className="list-disc pl-5">{req.conditions.map((c) => <li key={c.field + JSON.stringify(c.value)}>{describeCondition(c)}</li>)}</ul>
              <span className="block text-sm text-muted">
                Mọi điều kiện phải đạt trên cùng một văn bằng. Với xếp loại, ví chỉ đưa mục đạt hay không đạt mức được hỏi; với GPA, ví chứng minh đạt mốc mà không gửi điểm nếu văn bằng cho phép; mã ngành và năm tốt nghiệp thì phải đưa giá trị thật bên hỏi mới kiểm được;
                giấu đi hoặc không đạt thì họ thấy "chưa đáp ứng". Bạn vẫn gửi được.
              </span>
            </Row>
          )}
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
        <AnswerForm wallet={wallet} signed={signed} ready={asker.data !== undefined && !unverified} askerKey={asker.data?.authKey}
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

function AnswerForm({ wallet, signed, ready, askerKey, confirm }: {
  wallet: UnlockedWallet; signed: SignedRequest;
  /** Đã tra xong bên hỏi và khoá của họ. */
  ready: boolean;
  askerKey: string | null | undefined;
  /** Có khi không biết tên bên hỏi: người học phải tự xác nhận đã đối chiếu DID rồi mới gửi được. */
  confirm?: { checked: boolean; set: (v: boolean) => void };
}) {
  const { req } = signed;
  const vault = useMemo(() => openVault(wallet), [wallet]);
  const [picked, setPicked] = useState<string[]>([]);
  // Thuộc tính người học tự đổi, theo văn bằng; chưa đổi thì là đúng phần được hỏi (requestedNames).
  const [disclose, setDisclose] = useState<Record<string, string[]>>({});
  const [page, setPage] = useState(0);
  const local = useQuery({ queryKey: ["vault", "holder", wallet.address], queryFn: () => vault.list("holder"), retry: false });
  const matching = (local.data ?? []).filter((r) => !req.types || req.types.includes(r.meta.vcType));
  const pages = Math.max(1, Math.ceil(matching.length / PAGE_SIZE));
  const cur = Math.min(page, pages - 1);
  const shown = matching.slice(cur * PAGE_SIZE, (cur + 1) * PAGE_SIZE);
  const ids = shown.map((r) => r.vcId).join(",");

  // Khoá công khai của mọi đơn vị cấp trong danh sách, lấy ngay lúc mở trang: lấy sát lúc nộp thì máy chủ ghép được
  // hai lượt gọi và đoán ra văn bằng đã chọn.
  const issuers = [...new Set(matching.map((r) => r.meta.issuerAddress))].sort();
  const keys = useQuery({
    queryKey: ["vp-answer", "issuer-keys", issuers.join()],
    // Từng đơn vị một: một đơn vị không tra được thì chỉ văn bằng của nó không gửi được.
    queryFn: async () => new Map((await Promise.all(issuers.map((a) => issuerKeysOf([a]).catch((): IssuerKeys => new Map())))).flatMap((m) => [...m])),
    enabled: issuers.length > 0, staleTime: Infinity,
  });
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
    queryFn: () => statusesOfRecords(shown, chainViews())
      .catch(() => new Map<string, EffectiveStatus>(shown.map((r) => [r.vcId, "unknown"] as const))),
    enabled: shown.length > 0, staleTime: 30_000,
  });

  const recs = matching.filter((r) => picked.includes(r.vcId));
  const pickedPlains = usePickedPlains(recs, wallet, MAX_SHARE_VCS);
  // Mục điều kiện cần được chọn sẵn; người học vẫn bỏ chọn được (khi đó bên hỏi thấy "không đạt").
  const namesOf = (id: string, vc: Record<string, unknown>) => disclose[id] ?? requestedNames(vc, askedNames(vc, req));
  // Văn bằng cấp trước khi có mục khẳng định: muốn đạt điều kiện xếp loại thì phải lộ xếp loại thật, dù bên hỏi không đòi.
  const exposesRank = recs.some((r) => {
    const vc = pickedPlains.plains?.get(r.vcId);
    return vc !== undefined && !exactFields(req).includes("vnu:classification") && askedNames(vc, req).includes("vnu:classification")
      && namesOf(r.vcId, vc).includes("vnu:classification");
  });
  const gaps = answerGaps(req, recs.flatMap((r) => {
    const vc = pickedPlains.plains?.get(r.vcId);
    return vc ? [{ vcType: r.meta.vcType, vc: selectDisclosures(vc, namesOf(r.vcId, vc)), claims: localGpaClaims(vc, namesOf(r.vcId, vc), req.conditions) }] : [];
  }));
  // Mốc GPA của yêu cầu này, mốc bên này đã hỏi trước đó (nhớ trên thiết bị), và cách từng văn bằng đã chọn sẽ đáp.
  const gpaMarks = (req.conditions ?? []).flatMap((c) => (c.field === "gpa" ? [c.value] : []));
  const [askedBefore] = useState(() => askedGpaMarks(localStorage, wallet.address, req.aud));
  const otherMarks = gpaMarks.length > 0 ? askedBefore.filter((t) => !gpaMarks.includes(t)) : [];
  const gpaWays = recs.flatMap((r) => {
    const vc = pickedPlains.plains?.get(r.vcId);
    return vc ? gpaMarks.map((t) => ({ key: `${r.vcId}|${t}`, t, way: gpaWay(vc, namesOf(r.vcId, vc), t) })) : [];
  });
  const exposesGpa = !exactFields(req).includes("vnu:gpa") && gpaWays.some((x) => x.way === "value");
  const exposesFlatGpa = gpaMarks.length > 0 && !exactFields(req).includes("vnu:gpa") && recs.some((r) => {
    const vc = pickedPlains.plains?.get(r.vcId);
    return vc !== undefined && sendsFlatGpa(vc);
  });

  const send = useMutation({
    mutationFn: async () => {
      const plains = await openPlains(recs, wallet);
      const items = recs.map((r) => ({ vcId: r.vcId, plain: plains.get(r.vcId)!, meta: r.meta }));
      // Thiếu khoá thì tra lại CẢ danh sách, không chỉ đơn vị đã chọn.
      const lacks = (m?: IssuerKeys) => recs.some((r) => !m?.has(r.meta.issuerAddress));
      const issuerKeys = (lacks(keys.data) ? (await keys.refetch()).data : keys.data) ?? new Map();
      if (lacks(issuerKeys)) throw new Error("Chưa lấy được khoá công khai của đơn vị cấp văn bằng đã chọn. Kiểm tra mạng rồi thử lại.");
      const payload = buildAnswer(wallet, items, issuerKeys, signed,
        { select: (it) => selectDisclosures(it.plain, namesOf(it.vcId, it.plain)), askerKey });
      await api.postAnonymous(`/vp-requests/${req.id}/answer`, { blob: await sealAnswer(payload, req) });
      rememberGpaMarks(localStorage, wallet.address, req.aud, gpaMarks);
      return recs.length;
    },
  });

  if (send.isSuccess) {
    return (
      <div role="status"><Alert tone="ok" title="Đã gửi trả lời">
        {send.data} văn bằng đã được ký cho đúng yêu cầu này và mã hoá cho bên hỏi. Máy chủ xoá bản mã ngay khi họ nhận, hoặc khoảng 10 phút sau khi yêu cầu hết hạn.{" "}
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
  const lacking = (req.types ?? []).filter((b) => !matching.some((r) => r.meta.vcType === b));
  return (
    <Section title="Chọn văn bằng để gửi"
      description={lacking.length > 0 ? `Két của bạn không có loại được hỏi: ${lacking.map(maskLabel).join(", ")}. Bạn vẫn gửi được, bên hỏi sẽ thấy phần còn thiếu.` : undefined}>
      <ul className="border-t border-rule">
        {shown.map((r) => {
          const st = statuses.data?.get(r.vcId) ?? "unknown";
          const plain = opened.data?.get(r.vcId) ?? null;
          const can = st === "active" && plain !== null;
          return (
            <li key={r.vcId} className="border-b border-rule py-3 last:border-b-0">
              <label className="flex items-start gap-3">
                <input type="checkbox" className="w-5 h-5 mt-0.5" disabled={!can || send.isPending} checked={picked.includes(r.vcId)}
                  onChange={(e) => {
                    const on = e.target.checked;
                    setPicked((p) => (on ? [...p, r.vcId] : p.filter((x) => x !== r.vcId)));
                    if (!on) setDisclose(({ [r.vcId]: _gone, ...rest }) => rest);
                  }} />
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
        {recs.map((r) => {
          const vc = pickedPlains.plains?.get(r.vcId);
          return vc && (
            <DisclosurePicker key={r.vcId} vc={vc} title={vaultTitle(vc, r.meta.vcType)} requested={askedNames(vc, req)} selected={namesOf(r.vcId, vc)}
              onChange={(names) => setDisclose((d) => ({ ...d, [r.vcId]: names }))} />
          );
        })}
        {exposesRank && (
          <Alert tone="warn" title="Trả lời này lộ xếp loại thật">
            Bên hỏi chỉ cần biết bạn đạt mức nào, nhưng văn bằng này được cấp trước khi có mục khẳng định riêng cho từng mức. Bỏ chọn Xếp loại nếu bạn không muốn đưa.
          </Alert>
        )}
        {gpaWays.filter((x) => x.way === "claim" || x.way === "proof" || x.way === "below").map((x) => (
          <p key={x.key} className="text-sm">
            {x.way === "below"
              ? `GPA của bạn dưới ${formatGpa(x.t)} nên không chứng minh được mốc này; điểm không được gửi đi.`
              : `Chỉ chứng minh GPA từ ${formatGpa(x.t)}, không gửi điểm.`}
            {x.way === "proof" && <span className="ml-2"><Badge tone="info">Thử nghiệm</Badge></span>}
          </p>
        ))}
        {exposesGpa && (
          <Alert tone="warn" title="Trả lời này lộ điểm thật">
            Bên hỏi chỉ cần biết bạn đạt mốc nào, nhưng văn bằng này không chứng minh được mốc đó nếu giấu điểm. Bỏ chọn Điểm trung bình nếu bạn không muốn đưa.
          </Alert>
        )}
        {exposesFlatGpa && (
          <Alert tone="warn" title="Trả lời này lộ điểm thật">
            Bên hỏi chỉ cần biết bạn đạt mốc nào, nhưng bảng điểm dạng cũ chỉ gửi được nguyên vẹn, gồm cả điểm. Bỏ chọn văn bằng này nếu bạn không muốn đưa.
          </Alert>
        )}
        {otherMarks.length > 0 && (
          <Alert tone="warn" title="Bên này đã hỏi bạn mốc GPA khác">
            Trước đó bạn đã trả lời mốc {otherMarks.map(formatGpa).join("; ")}. Trả lời nhiều mốc khác nhau thì họ có thể đoán ra điểm.
          </Alert>
        )}
        {pickedPlains.error && <Alert tone="bad">{pickedPlains.error}</Alert>}
        {picked.length > 0 && pickedPlains.ready && (gaps.types.length > 0 || gaps.fields.length > 0 || gaps.conditions.length > 0) && (
          <Alert tone="warn" title="Trả lời còn thiếu so với yêu cầu">
            {gaps.types.length > 0 && <p>Chưa có loại văn bằng: {gaps.types.map(maskLabel).join(", ")}.</p>}
            {gaps.fields.length > 0 && <p>Chưa đưa thuộc tính: {gaps.fields.map(fieldLabel).join(", ")}.</p>}
            {gaps.conditions.map((t) => <p key={t}>Không đáp ứng điều kiện: {t}.</p>)}
            <p>Bạn vẫn gửi được; bên hỏi sẽ thấy phần còn thiếu.</p>
          </Alert>
        )}
        {confirm && (
          <label className="flex items-start gap-3">
            <input type="checkbox" className="w-5 h-5 mt-0.5" disabled={!ready} checked={confirm.checked} onChange={(e) => confirm.set(e.target.checked)} />
            <span>Tôi đã đối chiếu DID ở trên với bên đang hỏi tôi.</span>
          </label>
        )}
        {picked.length > MAX_SHARE_VCS && <Alert tone="bad">Mỗi lần gửi tối đa {MAX_SHARE_VCS} văn bằng.</Alert>}
        <button type="button" className="btn-primary" disabled={!ready || confirm?.checked === false || picked.length === 0 || !pickedPlains.ready || picked.length > MAX_SHARE_VCS || send.isPending}
          onClick={() => send.mutate()}>
          {send.isPending ? "Đang ký và gửi…" : picked.length > 0 ? `Ký và gửi ${picked.length} văn bằng` : "Ký và gửi"}
        </button>
        {send.isError && <Alert tone="bad" title="Chưa gửi được">{(send.error as Error).message}</Alert>}
      </div>
    </Section>
  );
}
