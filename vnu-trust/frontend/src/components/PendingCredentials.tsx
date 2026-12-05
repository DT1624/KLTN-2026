import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import type { UnlockedWallet } from "../lib/wallet";
import type { Vault, VaultRecord } from "../lib/vault";
import { openRecord } from "../lib/vcStore";
import { addDeclined } from "../lib/inbox";
import { chainViews, presentationPayload, verifyPayload, type CheckGroup, type ClientCheck, type ClientReport } from "../lib/verify";
import { credentialTitle } from "../lib/vcBuild";
import { Alert, Badge, Mono, Row, Section, Spinner } from "./ui";
import CredentialFields from "./CredentialFields";

type Opened = { plain: Record<string, unknown>; problems: string[] } | { error: string };

const GROUPS: Array<{ id: CheckGroup; title: string }> = [
  { id: "issuer", title: "Đúng đơn vị cấp" },
  { id: "integrity", title: "Toàn vẹn" },
  { id: "validity", title: "Hiệu lực" },
];

/** Có false ⇒ false; còn null ⇒ null; còn lại true (rỗng ⇒ null: chưa có gì để kết luận). */
const combine = (xs: ClientCheck[]): boolean | null =>
  xs.some((c) => c.passed === false) ? false : xs.length === 0 || xs.some((c) => c.passed === null) ? null : true;

const factOf = (r: ClientReport, name: string, label: string) =>
  r.checks.find((c) => c.name === name)?.facts?.find((f) => f.label === label)?.value;

/**
 * Văn bằng mới về từ hộp thư, chờ người học nhận. Mỗi mục được giải mã ngay trên máy để xem trước, rồi chạy
 * CHÍNH bộ xác minh của bên xác minh (verify.ts) trên một bản trình bày một văn bằng do ví này ký: kiểm chữ ký
 * đơn vị cấp, gốc Merkle (lô) có trên chuỗi và do đúng đơn vị neo, chỉ số thuộc lô, trạng thái hiệu lực.
 * Chỉ nhận được khi nội dung xác thực (toàn vẹn + đơn vị cấp đạt); không giải mã được / không khớp thì chỉ xoá.
 */
export default function PendingCredentials({ wallet, vault }: { wallet: UnlockedWallet; vault: Vault }) {
  const qc = useQueryClient();
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);

  const pending = useQuery({
    queryKey: ["vault", "pending", wallet.address],
    queryFn: () => vault.list("pending"),
    retry: false,
  });
  const recs: VaultRecord[] = pending.data ?? [];
  const ids = recs.map((r) => r.vcId).join(",");

  // Giải mã + đối chiếu với siêu dữ liệu (hash nội dung, DID của mình, bằng chứng Merkle) — chỉ trên máy.
  const opened = useQuery({
    queryKey: ["pending", "opened", ids, wallet.address],
    queryFn: async () => {
      const out = new Map<string, Opened>();
      await Promise.all(recs.map(async (r) => {
        try { out.set(r.vcId, await openRecord(r, wallet)); }
        catch (e) { out.set(r.vcId, { error: (e as Error).message }); }
      }));
      return out;
    },
    enabled: recs.length > 0, staleTime: Infinity,
  });

  // Xác minh đầy đủ với chuỗi, chỉ cho mục đã giải mã sạch. Một ChainViews dùng chung (gom lời gọi theo gốc/đơn vị).
  const okRecs = recs.filter((r) => { const o = opened.data?.get(r.vcId); return o && "plain" in o && o.problems.length === 0; });
  const okIds = okRecs.map((r) => r.vcId).join(",");
  const reports = useQuery({
    queryKey: ["pending", "verify", okIds, wallet.address],
    queryFn: async () => {
      const keys = new Map<string, string>();
      for (const a of new Set(okRecs.map((r) => r.meta.issuerAddress))) {
        // Không lấy được khoá ⇒ để trống: verifyPayload sẽ báo "Chữ ký của đơn vị cấp" không đạt, không bao giờ đạt nhầm.
        try { keys.set(a, (await api.get<{ public_key_hex: string }>(`/entities/by-address/${a}`)).public_key_hex); } catch { /* để trống */ }
      }
      const views = chainViews();
      const out = new Map<string, ClientReport>();
      await Promise.all(okRecs.map(async (r) => {
        const o = opened.data!.get(r.vcId) as { plain: Record<string, unknown> };
        const payload = presentationPayload(wallet, [{ vcId: r.vcId, plain: o.plain, meta: r.meta }], keys);
        out.set(r.vcId, await verifyPayload(payload, views));
      }));
      return out;
    },
    enabled: okRecs.length > 0, staleTime: 60_000,
  });

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["vault"] });
    window.dispatchEvent(new Event("vnu-vault"));
  };
  const accept = async (vcId: string) => {
    setBusy(vcId); setMsg(null);
    try {
      await vault.acceptPending(vcId);
      setMsg({ tone: "ok", text: "Đã nhận văn bằng vào két." });
      refresh();
    } catch (e) {
      setMsg({ tone: "bad", text: `Chưa nhận được: ${(e as Error).message}` });
    } finally { setBusy(null); }
  };
  // Văn bằng nhận được ngay: nội dung xác thực (toàn vẹn + đơn vị cấp đạt) theo bộ xác minh.
  const authenticOf = (vcId: string): boolean | null | undefined => {
    const rep = reports.data?.get(vcId);
    return rep ? rep.authenticByVcId[Object.keys(rep.authenticByVcId)[0] ?? ""] ?? null : undefined;
  };
  const acceptable = recs.filter((r) => authenticOf(r.vcId) === true);
  const acceptAll = async () => {
    setBusy("*"); setMsg(null);
    let ok = 0; const bad: string[] = [];
    for (const r of acceptable) {
      try { await vault.acceptPending(r.vcId); ok++; } catch (e) { bad.push((e as Error).message); }
    }
    setMsg(bad.length
      ? { tone: "bad", text: `Đã nhận ${ok} văn bằng; ${bad.length} văn bằng chưa nhận được: ${bad.slice(0, 2).join("; ")}` }
      : { tone: "ok", text: `Đã nhận ${ok} văn bằng vào két.` });
    setBusy(null);
    refresh();
  };
  const decline = async (vcId: string, broken: boolean) => {
    const q = broken
      ? "Xoá mục này khỏi danh sách chờ? Mục không mở được hoặc không khớp nên không dùng được."
      : "Từ chối văn bằng này? Văn bằng sẽ bị xoá khỏi thiết bị và không hiện lại. Văn bằng trên chuỗi vẫn tồn tại; muốn có lại phải nhờ đơn vị cấp cấp lại.";
    if (!confirm(q)) return;
    setBusy(vcId); setMsg(null);
    try {
      await vault.remove("pending", vcId);
      addDeclined(wallet.address, vcId);
      setMsg({ tone: "ok", text: broken ? "Đã xoá mục lỗi." : "Đã từ chối văn bằng." });
      refresh();
    } catch (e) {
      setMsg({ tone: "bad", text: `Chưa xoá được: ${(e as Error).message}` });
    } finally { setBusy(null); }
  };

  if (recs.length === 0) return null;

  return (
    <Section title={`Văn bằng chờ nhận (${recs.length})`}
      description="Văn bằng mới gửi tới ví này. Xem nội dung và kết quả kiểm tra rồi bấm Nhận để cất vào két, hoặc Từ chối.">
      {msg && <div className="mb-3" role="status"><Alert tone={msg.tone}>{msg.text}</Alert></div>}
      {recs.length > 1 && (
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <button type="button" className="btn-primary" disabled={busy !== null || acceptable.length === 0}
            onClick={() => { void acceptAll(); }}>
            {busy === "*" ? "Đang nhận…" : `Nhận tất cả văn bằng đạt kiểm tra (${acceptable.length})`}
          </button>
          {reports.isFetching && <span className="text-sm text-muted">Đang kiểm với chuỗi…</span>}
        </div>
      )}
      <ul className="space-y-4">
        {recs.map((r) => {
          const o = opened.data?.get(r.vcId);
          const rep = reports.data?.get(r.vcId);
          const issuerKey = "0x" + r.meta.issuerAddress.replace(/^0x/i, "").toLowerCase().padStart(64, "0");
          const issuerName = rep?.issuerNameByAddress?.[issuerKey];
          const broken = !!o && ("error" in o || o.problems.length > 0);
          const authentic = authenticOf(r.vcId);
          const plain = o && "plain" in o ? o.plain : null;
          const st = rep?.statusByVcId?.[r.vcId];
          const validity = rep ? combine(rep.checks.filter((c) => c.group === "validity" && !c.advisory)) : null;
          const root = rep && factOf(rep, "Gốc Merkle có trên chuỗi", "Gốc Merkle");
          const count = rep && factOf(rep, "Gốc Merkle có trên chuỗi", "Số văn bằng trong lô");
          const at = rep && factOf(rep, "Gốc Merkle do đúng đơn vị cấp neo", "Thời điểm neo");
          return (
            <li key={r.vcId} className="sheet p-5">
              <h3 className="text-base font-semibold">
                {plain && !broken ? credentialTitle(plain, r.meta.vcType) : "Văn bằng mới"}
              </h3>
              {issuerName && (
                <p className="mt-1 text-sm text-muted break-words">
                  <span className="font-semibold text-ink">{issuerName.name}</span>
                  {issuerName.code ? ` · mã ${issuerName.code}` : ""}
                  <span className="block text-sm text-muted">Tên đã đối chiếu chứng thư phê duyệt trên chuỗi</span>
                </p>
              )}
              <p className="mt-1 text-sm text-muted break-words">Đơn vị cấp <Mono value={r.meta.issuerDid || r.meta.issuerAddress} /></p>
              <p className="text-sm text-muted">Gửi tới ngày {new Date(r.storedAt).toLocaleDateString("vi-VN")}</p>

              {!o && <div className="mt-3"><Spinner label="Đang giải mã…" /></div>}
              {o && "error" in o && (
                <div className="mt-3"><Alert tone="bad" title="Không giải mã được">
                  {o.error}. Mục này không mở được bằng ví của bạn nên không dùng được; hãy xoá.
                </Alert></div>
              )}
              {o && "problems" in o && o.problems.length > 0 && (
                <div className="mt-3"><Alert tone="bad" title="Nội dung không khớp bản neo">
                  {o.problems.join("; ")}. Không nhận được văn bằng này; hãy xoá và liên hệ đơn vị cấp.
                </Alert></div>
              )}

              {plain && !broken && (
                <>
                  <div className="mt-3"><CredentialFields vc={plain} /></div>
                  <div className="mt-4 border-t border-rule pt-3">
                    {reports.isFetching && !rep && <Spinner label="Đang kiểm với chuỗi…" />}
                    {reports.isError && <Alert tone="warn">Chưa kiểm được: {(reports.error as Error).message}</Alert>}
                    {rep && (
                      <>
                        <div className="flex flex-wrap gap-3">
                          {GROUPS.map((g) => {
                            const v = combine(rep.checks.filter((c) => c.group === g.id && !c.advisory));
                            return (
                              <span key={g.id} className="flex items-center gap-1.5 text-sm">
                                {g.title}
                                {v === true ? <Badge tone="ok">Đạt</Badge> : v === null ? <Badge tone="warn">Không kiểm được</Badge> : <Badge tone="bad">Không đạt</Badge>}
                              </span>
                            );
                          })}
                        </div>
                        {root && (
                          <dl className="mt-3 space-y-1.5">
                            <Row label="Thuộc lô (gốc Merkle)"><Mono value={root} /></Row>
                            {(count || at) && (
                              <Row label="Lô trên chuỗi">
                                {[count && `${count} văn bằng`, at && `neo lúc ${new Date(at).toLocaleString("vi-VN")}`].filter(Boolean).join(", ")}
                              </Row>
                            )}
                          </dl>
                        )}
                        {st && (
                          <p className="mt-2 flex flex-wrap items-center gap-2 text-sm">
                            <Badge tone={st.state === "valid" ? "ok" : st.state === "unknown" ? "muted" : "bad"}>{st.label}</Badge>
                            {st.reason && <span className="text-son break-words">{st.reason}</span>}
                          </p>
                        )}
                        {authentic === true && validity !== true && (
                          <p className="mt-2 text-sm text-muted">Văn bằng đúng của đơn vị cấp nhưng hiện chưa còn hiệu lực hoặc chưa kiểm được hiệu lực.</p>
                        )}
                      </>
                    )}
                  </div>
                </>
              )}

              <div className="mt-4 flex flex-wrap gap-2">
                {!broken && (
                  <button type="button" className="btn-primary" disabled={busy !== null || authentic !== true}
                    onClick={() => { void accept(r.vcId); }}>
                    {busy === r.vcId ? "Đang xử lý…" : "Nhận vào két"}
                  </button>
                )}
                {!broken && authentic === null && (
                  <button type="button" className="btn-secondary" disabled={reports.isFetching}
                    onClick={() => { void reports.refetch(); }}>Kiểm lại</button>
                )}
                <button type="button" className="btn-secondary" disabled={busy !== null}
                  onClick={() => { void decline(r.vcId, broken); }}>
                  {broken ? "Xoá" : "Từ chối"}
                </button>
              </div>
              {!broken && authentic === false && (
                <p className="mt-2 text-sm text-son">Không nhận được: văn bằng không qua phép kiểm toàn vẹn hoặc đơn vị cấp.</p>
              )}
            </li>
          );
        })}
      </ul>
    </Section>
  );
}
