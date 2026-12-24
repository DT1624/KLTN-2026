import { useMemo, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiError } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useMe } from "../hooks/useChain";
import { useTitle } from "../hooks/useTitle";
import { chainViews } from "../lib/verify";
import { lookupAsker } from "../lib/vpAnswer";
import { boxIdOf, buildPairAnswer, decodePairLink, PAIR_PATH, pairLinkProblem, type SignedPairLink } from "../lib/pairing";
import { Alert, Mono, Row, Section } from "../components/ui";

/** Trang sinh viên mở từ liên kết trường gửi. Nội dung nằm sau dấu #, máy chủ không thấy. */
export default function PairWallet() {
  useTitle("Ghép mã sinh viên với ví");
  const { hash } = useLocation();
  const code = hash.startsWith("#p=") ? hash.slice(3) : "";
  const parsed = useMemo(() => {
    try { return { signed: decodePairLink(code) }; } catch (e) { return { error: (e as Error).message }; }
  }, [code]);
  return (
    <div className="max-w-4xl space-y-6">
      <header>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">Ghép mã sinh viên với ví</h1>
        <p className="mt-2 text-muted max-w-prose">
          Xác nhận ví này là của bạn để trường gửi văn bằng vào đúng ví. Chỉ đơn vị cấp mở được trả lời.
        </p>
      </header>
      {"error" in parsed ? <Alert tone="bad" title="Không đọc được liên kết">{parsed.error} Hãy mở lại đúng liên kết trong email của trường.</Alert>
        : <PairView key={code} signed={parsed.signed!} returnTo={`${PAIR_PATH}${hash}`} />}
    </div>
  );
}

function PairView({ signed, returnTo }: { signed: SignedPairLink; returnTo: string }) {
  const { wallet } = useWallet();
  const me = useMe();
  const { link } = signed;
  const [openedAt] = useState(() => Date.now());
  const [agreed, setAgreed] = useState(false);
  const asker = useQuery({
    queryKey: ["vp-asker", link.iss], queryFn: () => lookupAsker(link.iss, chainViews()),
    enabled: pairLinkProblem(signed, null, openedAt)?.code !== "signature", staleTime: 60_000, retry: false,
  });
  const problem = pairLinkProblem(signed, asker.data?.authKey, openedAt);
  const send = useMutation({
    mutationFn: async () => api.postAnonymous(`/pairings/${boxIdOf(link.code)}/answer`, { blob: await buildPairAnswer(wallet!, signed, asker.data?.authKey) }),
  });
  if (problem?.code === "signature" || problem?.code === "owner") return <Alert tone="bad" title="Không dùng được liên kết này">{problem.text}</Alert>;
  if (send.isSuccess) {
    return (
      <Alert tone="ok" title="Đã gửi xác nhận">
        Mã sinh viên <strong>{link.student}</strong> ghép với ví đang mở. Khi trường cấp văn bằng, bạn sẽ thấy ở <Link className="link" to="/holder">Văn bằng của tôi</Link>.
      </Alert>
    );
  }
  const noDid = me.data ? !me.data.onChain.hasActiveDid : false;
  const gone = send.error instanceof ApiError && [404, 409, 410].includes(send.error.status);
  return (
    <>
      {problem?.code === "expired" && <Alert tone="warn" title="Liên kết có thể đã hết hạn">{problem.text}</Alert>}
      {problem?.code === "unverified" && asker.data && (
        <Alert tone="warn" title="Chưa kiểm được đơn vị cấp">
          {problem.text}
          <button type="button" className="btn-secondary mt-3" disabled={asker.isFetching} onClick={() => { void asker.refetch(); }}>Kiểm lại</button>
        </Alert>
      )}
      <Section title="Kiểm lại trước khi xác nhận">
        <dl className="space-y-3">
          <Row label="Mã sinh viên"><strong className="text-lg">{link.student}</strong></Row>
          <Row label="Đơn vị cấp">{asker.data?.name ? <strong>{asker.data.name}</strong> : asker.data ? "Không xác định được tên" : "Đang tra trên chuỗi…"}</Row>
          <Row label="DID đơn vị"><Mono value={link.iss} truncate={false} /></Row>
          <Row label="Hạn">{new Date(link.exp * 1000).toLocaleString("vi-VN")}</Row>
          {wallet && <Row label="Ví của bạn"><Mono value={wallet.address} truncate={false} /></Row>}
        </dl>
        {asker.data && !asker.data.name && (
          <div className="mt-4"><Alert tone="warn">Không thấy đơn vị này trong danh sách được phê duyệt. Hãy hỏi lại trường trước khi xác nhận.</Alert></div>
        )}
      </Section>
      {!wallet ? (
        <Section title="Mở ví để xác nhận" description="Chưa có ví thì tạo mới. Xong bạn sẽ quay lại đúng liên kết này.">
          <Link className="btn-primary" to="/wallet" state={{ returnTo }}>Mở hoặc tạo ví</Link>
        </Section>
      ) : noDid ? (
        <Alert tone="warn" title="Ví này chưa đăng ký DID">
          Trường chỉ cấp văn bằng cho ví có DID đang hoạt động. Hãy đăng ký ở <Link className="link" to="/account">trang Tài khoản</Link>, rồi mở lại liên kết trong email.
        </Alert>
      ) : (
        <Section title="Xác nhận">
          <label className="flex items-start gap-3">
            <input type="checkbox" className="mt-1 w-5 h-5" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} />
            <span>Mã sinh viên ở trên đúng là của tôi, và tôi muốn nhận văn bằng vào ví này.</span>
          </label>
          <button type="button" className="btn-primary mt-4" onClick={() => send.mutate()}
            disabled={!agreed || send.isPending || gone || !asker.data || problem?.code === "unverified"}>
            {send.isPending ? "Đang ký và gửi…" : "Ký xác nhận và gửi"}
          </button>
          {send.isError && <div className="mt-4"><Alert tone="bad" title="Chưa gửi được">{send.error.message}{gone ? ". Hãy xin trường gửi liên kết mới." : ""}</Alert></div>}
        </Section>
      )}
    </>
  );
}
