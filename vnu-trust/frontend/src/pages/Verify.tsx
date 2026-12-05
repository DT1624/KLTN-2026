import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiError, type VerificationReport } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useTitle } from "../hooks/useTitle";
import { openPresentation, parseShareInput } from "../lib/vcStore";
import type { ShareBlob } from "../lib/vcCrypto";
import { chainViews, verifyPayload, type CheckFact, type CheckGroup, type ClientCheck, type ClientReport, type SharePayload } from "../lib/verify";
import { groupByScopeKey, mergeChecks, summarizeStates, type MergedCheck } from "../lib/verifyView";
import { credentialTitle, statusBase } from "../lib/vcBuild";
import { subjectName } from "../lib/vcDisplay";
import CredentialFields from "../components/CredentialFields";
import { Alert, Spinner, Mono, Empty, Row, StatusBadge, Badge, Section } from "../components/ui";
import { IconCheck, IconCross } from "../components/icons";
import Rosette from "../components/Rosette";
import Seal from "../components/Seal";
import QrScanner from "../components/QrScanner";
import Pager from "../components/Pager";
import { PAGE_SIZE } from "../lib/pageSize";
import { VC_TYPES } from "../lib/constants";

// Tên bước do máy chủ trả về sang nhãn dễ hiểu; không khớp thì hiện nguyên tên.
const CHECK_LABEL: Record<string, string> = {
  "Tải VP từ IPFS": "Lấy được bản trình bày đã mã hoá",
  "Toàn vẹn nội dung VP": "Bản trình bày còn nguyên vẹn",
  "Chữ ký của người trình bày": "Chữ ký của người trình bày hợp lệ",
  "DID người trình bày còn hiệu lực": "Danh tính người trình bày còn hoạt động",
  "Tất cả chứng chỉ còn hiệu lực": "Văn bằng chưa bị thu hồi, tạm ngưng hay hết hạn",
  "Nội dung văn bằng khớp bản neo trên chuỗi": "Nội dung văn bằng khớp gốc Merkle đã neo trên chuỗi",
};
const checkLabel = (name: string) => CHECK_LABEL[name] ?? name;

/** DID của đơn vị cấp kết thúc bằng địa chỉ ví → đường dẫn danh sách trạng thái công khai (thu hồi). */
function statusListUrl(issuerDid: string): string | null {
  const m = issuerDid.match(/(0x[0-9a-fA-F]{64})$/);
  return m ? `${statusBase()}/status/${m[1]!.toLowerCase()}/revocation` : null;
}

/** Địa chỉ cuối DID đơn vị cấp, chuẩn hoá (0x + 64 hex thường) để tra tên đã kiểm. */
function issuerAddrOfDid(did: string): string {
  const m = did.match(/(0x[0-9a-fA-F]{1,64})$/);
  return m ? "0x" + m[1]!.slice(2).toLowerCase().padStart(64, "0") : "";
}

interface VerifyResult {
  client: ClientReport | null;
  server: VerificationReport | null;
  serverErr: string | null;
  legacy: boolean;
  vp: Record<string, unknown>;
  evidence: SharePayload["evidence"];
  holderPublicKeyHex?: string;
}

const isRecord = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

/**
 * Chi tiết của một phép kiểm, thu gọn mặc định. Chỉ dựng nội dung khi người dùng mở (trang có thể có hàng trăm
 * phép kiểm khi bản trình bày nhiều văn bằng), nên không tốn gì lúc hiện kết quả.
 */
function CheckFacts({ facts }: { facts: CheckFact[] }) {
  const [open, setOpen] = useState(false);
  return (
    <details className="mt-1" onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary className="cursor-pointer text-sm text-muted select-none">Chi tiết</summary>
      {open && (
        <dl className="mt-2 space-y-1.5">
          {facts.map((f, k) => (
            <Row key={k} label={f.label}>
              {f.kind === "hex" ? <Mono value={f.value} />
                : f.kind === "time" ? new Date(f.value).toLocaleString("vi-VN")
                  : f.value}
            </Row>
          ))}
        </dl>
      )}
    </details>
  );
}

/**
 * Nội dung người trình bày KHAI cho một văn bằng không qua kiểm tra (toàn vẹn / đơn vị cấp) hoặc chưa kiểm xong.
 * Thu gọn mặc định, chỉ dựng khi mở, khung đỏ và nhãn "CHƯA xác thực": để bên xác minh biết họ đã được đưa gì
 * (đối chất, báo gian lận), nhưng không thể đọc nhầm thành nội dung đã xác minh.
 */
function UnverifiedContent({ vc }: { vc: Record<string, unknown> }) {
  const [open, setOpen] = useState(false);
  return (
    <details className="mt-2" onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary className="cursor-pointer text-sm text-son select-none">Xem nội dung được khai (CHƯA xác thực)</summary>
      {open && (
        <div className="mt-2 rounded-sheet border border-son p-3">
          <p className="mb-2 text-sm font-semibold text-son">
            Chưa xác thực: có thể đã bị sửa hoặc làm giả. Không dùng để kết luận.
          </p>
          <CredentialFields vc={vc} />
        </div>
      )}
    </details>
  );
}

/**
 * Nội dung một văn bằng cho bên xác minh. CHỈ hiện khi `authentic === true` (verify.ts: toàn vẹn + đơn vị cấp đều
 * đạt); nếu không, nói rõ vì sao không hiện, để không ai đọc nhầm một nội dung đã bị sửa hay do khoá lạ ký.
 */
function CredentialContent({ vc, authentic, validity }: {
  vc: Record<string, unknown>; authentic: boolean | null | undefined; validity: boolean | null;
}) {
  if (authentic !== true) {
    return (
      <div className="mt-3">
        <Note>
          {authentic === null
            ? "Chưa hiện nội dung: chưa kiểm xong đơn vị cấp."
            : "Không hiện nội dung: văn bằng không qua phép kiểm toàn vẹn hoặc đơn vị cấp."}
        </Note>
        <UnverifiedContent vc={vc} />
      </div>
    );
  }
  return (
    <div className="mt-3">
      {validity !== true && (
        <p className="mb-2 text-sm text-son">
          {validity === null
            ? "Nội dung đúng của đơn vị cấp; chưa kiểm được hiệu lực."
            : "Nội dung đúng của đơn vị cấp; văn bằng không còn hiệu lực."}
        </p>
      )}
      <CredentialFields vc={vc} />
    </div>
  );
}

/** Chú thích / giải thích phụ: một kiểu thống nhất (nhỏ, nghiêng, mờ) để phân biệt với nội dung chính. Đổi kiểu ở đây là đủ. */
function Note({ as: Tag = "p", className = "", children }: {
  as?: "p" | "span"; className?: string; children: React.ReactNode;
}) {
  return <Tag className={`text-sm italic text-muted ${className}`}>{children}</Tag>;
}

/** Một dòng phép kiểm; dùng chung cho thẻ văn bằng, khối Đơn vị cấp, Lô đã neo và Người xuất trình. */
function CheckRow({ c, client, appliesTo }: { c: ClientCheck; client: ClientReport; appliesTo?: string }) {
  return (
    <li className="grid grid-cols-[minmax(0,1fr)_auto] gap-3 px-4 py-3 border-t border-rule first:border-t-0 items-center">
      <div className="min-w-0">
        <p className="font-semibold">
          {c.name}
          {c.advisory && <Note as="span" className="ml-2 font-normal">(tham khảo)</Note>}
          {appliesTo && <Note as="span" className="ml-2 font-normal">({appliesTo})</Note>}
        </p>
        {c.name === "Gốc Merkle do đúng đơn vị cấp neo" && c.passed === true && c.vcId
          && client.anchoredAtByVcId?.[c.vcId] !== undefined && client.vcTypeByVcId[c.vcId] !== undefined && (
          <Note className="mt-0.5 break-words">
            {`Neo lúc ${new Date(client.anchoredAtByVcId[c.vcId]! * 1000).toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" })} ${new Date(client.anchoredAtByVcId[c.vcId]! * 1000).toLocaleDateString("vi-VN")}; khi đó đơn vị có quyền cấp loại ${VC_TYPES.find((t) => t.bit === client.vcTypeByVcId[c.vcId!])?.label ?? `#${client.vcTypeByVcId[c.vcId]}`} (chuỗi đã kiểm lúc neo)`}
          </Note>
        )}
        {(c.passed !== true || c.advisory) && (
          <Note className="mt-0.5 break-words">{c.detail}</Note>
        )}
        {c.advisory && c.passed === false && (
          <Note>Không ảnh hưởng kết luận chính.</Note>
        )}
        {c.facts && c.facts.length > 0 && <CheckFacts facts={c.facts} />}
      </div>
      {c.passed === true ? <Badge tone="ok">Đạt</Badge>
        : c.passed === null ? <Badge tone={c.advisory ? "muted" : "warn"}>Không kiểm được</Badge>
          : <Badge tone={c.advisory ? "warn" : "bad"}>{c.advisory ? "Cần lưu ý" : "Không đạt"}</Badge>}
    </li>
  );
}

/**
 * Danh sách phép kiểm đã gộp: phép chưa đạt (không đạt, không kiểm được) hiện sẵn; phép đạt thu gọn trong
 * <details> để trang không dài ra theo số văn bằng. Chỉ dựng nội dung khi mở.
 */
function CheckList({ items, client, titleOf, showApplies = true }: {
  items: MergedCheck[]; client: ClientReport; titleOf: (vcId: string) => string; showApplies?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const applies = (m: MergedCheck): string | undefined => {
    if (!showApplies || m.vcIds.length === 0) return undefined;
    return m.merged ? `áp cho ${m.vcIds.length} văn bằng` : titleOf(m.vcIds[0]!);
  };
  const row = (m: MergedCheck, i: number) => (
    <CheckRow key={`${m.check.scopeKey ?? ""}-${m.check.name}-${m.vcIds[0] ?? ""}-${i}`} c={m.check} client={client} appliesTo={applies(m)} />
  );
  const bad = items.filter((m) => m.check.passed !== true);
  const good = items.filter((m) => m.check.passed === true);
  if (items.length === 0) return null;
  return (
    <div className="mt-3">
      {bad.length > 0 && <ul className="rounded-sheet border border-rule overflow-hidden">{bad.map(row)}</ul>}
      {good.length > 0 && (
        <details className="mt-2" onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
          <summary className="cursor-pointer text-sm text-muted select-none">{`Xem ${good.length} phép kiểm đạt`}</summary>
          {open && <ul className="rounded-sheet border border-rule overflow-hidden mt-2">{good.map(row)}</ul>}
        </details>
      )}
    </div>
  );
}

const CARD_GROUPS: Array<{ id: CheckGroup; title: string }> = [
  { id: "integrity", title: "Toàn vẹn" },
  { id: "issuer", title: "Đơn vị cấp" },
  { id: "validity", title: "Hiệu lực" },
];

const GROUPS: Array<{ id: CheckGroup; title: string }> = [
  { id: "issuer", title: "Đúng đơn vị cấp" },
  { id: "integrity", title: "Toàn vẹn dữ liệu" },
  { id: "validity", title: "Hiệu lực văn bằng" },
];

/** Kết luận chính: do CHÍNH TRÌNH DUYỆT này tính, hỏi thẳng chuỗi; máy chủ chỉ là đối chiếu phụ. */
function ClientResult({ result, verdictRef }: { result: VerifyResult; verdictRef: React.RefObject<HTMLHeadingElement> }) {
  const { client, server, serverErr, legacy, vp } = result;
  const vcs = Array.isArray(vp.verifiableCredential) ? (vp.verifiableCredential as unknown[]) : [];
  const disagree = client !== null && client.overallValid !== null && server !== null
    && server.overallValid !== client.overallValid;
  const [pageRaw, setPage] = useState(0);
  const pages = Math.max(1, Math.ceil(vcs.length / PAGE_SIZE));
  const page = Math.min(pageRaw, pages - 1);
  const vcIdAt = (v: unknown, i: number) => (isRecord(v) && typeof v.id === "string" ? v.id : `#${i + 1}`);
  // Hiệu lực của từng văn bằng: các phép chính nhóm hiệu lực gắn vcId đó, cộng phép "DID người giữ còn hoạt động" (của cả VP).
  const validityOf = (id: string): boolean | null => {
    const xs = client?.checks.filter((c) => c.group === "validity" && !c.advisory && (c.vcId === id || c.vcId === undefined)) ?? [];
    return xs.length === 0 || xs.some((c) => c.passed === false) ? false : xs.some((c) => c.passed === null) ? null : true;
  };
  // Họ tên người trình bày: chỉ lấy từ văn bằng có nội dung xác thực (đơn vị cấp đã ký lên họ tên).
  const holderNames = [...new Set(vcs.flatMap((v, i) =>
    client?.authenticByVcId?.[vcIdAt(v, i)] === true ? [subjectName(v)].filter(Boolean) : []))];

  const titleOf = (id: string, v?: unknown): string => {
    const t = client?.vcTypeByVcId?.[id];
    if (t === undefined) return "Văn bằng (chưa xác nhận loại trên chuỗi)";
    const rec = v ?? vcs.find((x, i) => vcIdAt(x, i) === id);
    return credentialTitle(isRecord(rec) ? rec : null, t);
  };
  // Thời điểm thu hồi (nếu phép kiểm đã ghi) để hiện cạnh lý do.
  const revokedAt = (id: string): string | undefined =>
    client?.checks.find((c) => c.vcId === id && c.facts?.some((f) => f.label === "Thời điểm thu hồi"))
      ?.facts?.find((f) => f.label === "Thời điểm thu hồi")?.value;

  const content = vcs.length > 0 && (
    <Section title="Văn bằng trong bản trình bày">
      <ul className="border-t border-rule">
        {vcs.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((v, j) => {
          const i = page * PAGE_SIZE + j;
          const vc = isRecord(v) ? v : {};
          const id = vcIdAt(v, i);
          const issuer = typeof vc.issuer === "string" ? vc.issuer : "";
          const issuerName = issuer ? client?.issuerNameByAddress?.[issuerAddrOfDid(issuer)] : undefined;
          const from = typeof vc.validFrom === "string" ? Date.parse(vc.validFrom) : NaN;
          const st = client?.statusByVcId?.[id];
          return (
            <li key={`${id}-${i}`} className="flex flex-col sm:flex-row items-start gap-4 border-b border-rule py-4 last:border-b-0">
              <Rosette seed={id} size={56} />
              <div className="min-w-0 flex-1 w-full">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <h3 className="text-base font-semibold">{titleOf(id, v)}</h3>
                  {st && <Badge tone={st.state === "valid" ? "ok" : st.state === "unknown" ? "muted" : "bad"}>{st.label}</Badge>}
                </div>
                {issuerName && (
                  <p className="mt-1 text-sm text-muted">
                    <span className="font-semibold text-ink">{issuerName.name}</span>
                    {issuerName.code ? ` · mã ${issuerName.code}` : ""}
                    <Note as="span">{" · đã đối chiếu trên chuỗi"}</Note>
                  </p>
                )}
                {issuer && <p className="mt-1 text-sm text-muted">Cấp bởi <Mono value={issuer} /></p>}
                {!Number.isNaN(from) && (
                  <p className="mt-1 text-sm text-muted">Có hiệu lực từ ngày {new Date(from).toLocaleDateString("vi-VN")}</p>
                )}
                {client && (
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
                    {CARD_GROUPS.map((g) => {
                      const core = client.checks.filter((c) => c.group === g.id && !c.advisory
                        && (c.vcId === id || c.scope === "presentation"));
                      const s = core.some((c) => c.passed === false) ? false : core.some((c) => c.passed === null) ? null : true;
                      return (
                        <span key={g.id} className="flex items-center gap-1.5 text-sm">
                          {g.title}
                          {s === true ? <Badge tone="ok">Đạt</Badge> : s === null ? <Badge tone="warn">Không kiểm được</Badge> : <Badge tone="bad">Không đạt</Badge>}
                        </span>
                      );
                    })}
                  </div>
                )}
                {st && st.state !== "valid" && (
                  <p className="mt-2 text-sm text-son break-words">
                    {st.reason}
                    {revokedAt(id) && ` (thu hồi lúc ${new Date(revokedAt(id)!).toLocaleString("vi-VN")})`}
                  </p>
                )}
                <CredentialContent vc={vc} authentic={client?.authenticByVcId?.[id]} validity={validityOf(id)} />
                {client && (
                  <CheckList client={client} titleOf={(x) => x} showApplies={false}
                    items={client.checks.filter((c) => c.vcId === id && c.scope === "credential")
                      .map((c) => ({ check: c, vcIds: [], merged: false }))} />
                )}
              </div>
            </li>
          );
        })}
      </ul>
      <Pager page={page} pages={pages} hasNext={page < pages - 1} onPage={setPage} />
      {typeof vp.holder === "string" && !client && (
        <dl className="space-y-3 mt-4">
          <Row label="Người trình bày"><Mono value={vp.holder} /></Row>
        </dl>
      )}
    </Section>
  );

  // Phép dùng chung cho nhiều văn bằng (đơn vị cấp, lô) gộp thành một dòng "(áp cho N văn bằng)" thay vì lặp theo từng văn bằng.
  const titleFor = (id: string) => titleOf(id);
  const issuerBlocks = client ? groupByScopeKey(mergeChecks(client.checks, "issuer")) : [];
  const issuerSection = client && issuerBlocks.length > 0 && (
    <Section title="Đơn vị cấp">
      <div className="space-y-5">
        {issuerBlocks.map((b) => {
          const nm = client.issuerNameByAddress?.[b.key];
          return (
            <div key={b.key}>
              {nm && (
                <p className="font-semibold">{nm.name}{nm.code ? ` · mã ${nm.code}` : ""}</p>
              )}
              {b.key && <p className="text-sm text-muted break-words"><Mono value={b.key} /></p>}
              <CheckList items={b.items} client={client} titleOf={titleFor} />
            </div>
          );
        })}
      </div>
    </Section>
  );

  const batchBlocks = client ? groupByScopeKey(mergeChecks(client.checks, "batch")) : [];
  const batchSection = client && batchBlocks.length > 0 && (
    <Section title="Lô đã neo">
      <div className="space-y-5">
        {batchBlocks.map((b) => {
          const root = b.key.split("|")[0] ?? "";
          const ids = [...new Set(b.items.flatMap((m) => m.vcIds))];
          const count = client.checks
            .find((c) => c.scope === "batch" && c.scopeKey === b.key && c.name === "Gốc Merkle có trên chuỗi")
            ?.facts?.find((f) => f.label === "Số văn bằng trong lô")?.value;
          return (
            <div key={b.key}>
              <p className="text-sm text-muted break-words">Gốc Merkle <Mono value={root} /></p>
              {count && <Note>{`${count} văn bằng trong lô`}</Note>}
              {ids.length > 0 && (
                <Note className="break-words">{`Trong bản trình bày: ${ids.map(titleFor).join("; ")}`}</Note>
              )}
              <CheckList items={b.items} client={client} titleOf={titleFor} />
            </div>
          );
        })}
      </div>
    </Section>
  );

  // Mục "Người xuất trình": chỉ đọc kết quả các phép kiểm đã có trong client.checks, không kiểm lại.
  const checkOf = (name: string) => client?.checks.find((c) => c.name === name);
  const sigPassed = [checkOf("Chữ ký của người giữ văn bằng")?.passed, checkOf("Khoá người giữ khớp DID")?.passed];
  const sigKeyState: boolean | null = sigPassed.some((p) => p === false) ? false : sigPassed.every((p) => p === true) ? true : null;
  const didActive = checkOf("DID người giữ còn hoạt động")?.passed;
  const createdMs = typeof vp.created === "string" ? Date.parse(vp.created) : NaN;
  const presenter = client && (
    <Section title="Người xuất trình">
      <dl className="space-y-3">
        <Row label="DID">{typeof vp.holder === "string" ? <Mono value={vp.holder} /> : "không rõ"}</Row>
        <Row label="Khoá đã ký bản trình bày">
          {result.holderPublicKeyHex ? <Mono value={result.holderPublicKeyHex} /> : "không rõ"}
        </Row>
        <Row label="Thời điểm tạo bản trình bày">
          {Number.isNaN(createdMs) ? "không rõ" : new Date(createdMs).toLocaleString("vi-VN")}
        </Row>
        {holderNames.length > 0 && (
          <Row label="Họ tên">
            {holderNames.join("; ")}
            <Note as="span" className="block">
              {holderNames.length > 1 ? "Các văn bằng ghi họ tên khác nhau, cần đối chiếu thêm." : "Theo văn bằng đã được đơn vị cấp ký."}
            </Note>
          </Row>
        )}
        <Row label="Chữ ký và khoá">
          {sigKeyState === true ? <Badge tone="ok">Đạt</Badge> : sigKeyState === false ? <Badge tone="bad">Không đạt</Badge> : <Badge tone="muted">Chưa kiểm xong</Badge>}
        </Row>
        <Row label="DID còn hoạt động">
          {didActive === true ? <Badge tone="ok">Đạt</Badge> : didActive === false ? <Badge tone="bad">Không đạt</Badge> : <Badge tone="muted">Không đọc được chuỗi</Badge>}
        </Row>
      </dl>
      <Note className="mt-4">
        Chữ ký chỉ cho biết người tạo liên kết giữ khoá; liên kết có thể đã được chuyển tiếp.
      </Note>
      {client && <CheckList items={mergeChecks(client.checks, "presentation")} client={client} titleOf={titleFor} />}
    </Section>
  );

  if (!client) {
    return (
      <div className="space-y-6">
        <Alert tone="warn" title="Chưa có kết quả từ trình duyệt">
          Liên kết tạo bằng phiên bản cũ — chỉ có kết quả của máy chủ.
          {serverErr ? ` Máy chủ cũng báo lỗi: ${serverErr}` : ""}
        </Alert>
        {legacy && content}
      </div>
    );
  }

  const ok = client.overallValid;
  const failed = client.checks.find((c) => c.passed === false && !c.advisory);
  const summary = summarizeStates(client.statusByVcId);
  return (
    <div className="space-y-6">
      <section className="sheet shadow-raised p-6 sm:p-8">
        <div className="flex gap-4 items-start">
          <span className={`w-11 h-11 shrink-0 rounded-full grid place-items-center ${
            ok === true ? "bg-success-soft text-success" : ok === null ? "bg-warning-soft text-ink" : "bg-son-tint text-son"}`}>
            {ok === true ? <IconCheck className="w-6 h-6" /> : <IconCross className="w-6 h-6" />}
          </span>
          <div className="min-w-0">
            <h2 ref={verdictRef} tabIndex={-1}
              className={`text-3xl font-bold tracking-tight ${ok === false ? "text-son" : "text-ink"}`}>
              {ok === true ? (vcs.length > 1 ? `${vcs.length} văn bằng đều thật` : "Văn bằng thật")
                : ok === null ? "Chưa xác minh được đầy đủ với chuỗi" : "Không xác minh được"}
            </h2>
            <p className="mt-2 text-lg text-ink-2 max-w-[52ch]">
              {ok === true && "Trình duyệt của bạn đã tự kiểm chữ ký, cây Merkle và hỏi thẳng chuỗi."}
              {ok === null && "Có phép kiểm chuỗi chưa trả lời; không được coi là đạt. Thử lại sau."}
              {ok === false && (failed ? `${failed.name}: ${failed.detail}` : "Có phép kiểm không đạt.")}
            </p>
            {summary && <Note className="mt-1">{summary}</Note>}
          </div>
        </div>

        <div className="mt-6 space-y-5">
          {GROUPS.map((g) => {
            const items = client.checks.filter((c) => c.group === g.id);
            const core = items.filter((c) => !c.advisory);
            const gs = core.some((c) => c.passed === false) ? false : core.some((c) => c.passed === null) ? null : true;
            return (
              <div key={g.id}>
                <div className="flex items-center justify-between gap-3">
                  <h3 className="text-base font-semibold">{g.title}</h3>
                  {gs === true ? <Badge tone="ok">Đạt</Badge>
                    : gs === null ? <Badge tone="warn">Không kiểm được</Badge> : <Badge tone="bad">Không đạt</Badge>}
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {disagree && (
        <Alert tone="warn" title="Kết luận khác nhau">
          Máy chủ và trình duyệt cho kết luận khác nhau — tin kết quả của trình duyệt.
        </Alert>
      )}
      {serverErr && (
        <Alert tone="warn" title="Báo cáo của máy chủ">{serverErr}</Alert>
      )}
      {content}
      {issuerSection}
      {batchSection}
      {presenter}
    </div>
  );
}

/** Trang xác minh công khai: bên xác minh mở liên kết người học gửi là vào thẳng đây. */
export default function Verify() {
  useTitle("Xác minh văn bằng");
  const { token: routeToken } = useParams();
  const { wallet } = useWallet();
  const inputId = useId();
  const verdictRef = useRef<HTMLHeadingElement>(null);
  // P3: khoá giải mã nằm trong FRAGMENT (#k=…) — trình duyệt không gửi phần này lên máy chủ.
  const routeKey = new URLSearchParams(location.hash.slice(1)).get("k");
  const [token, setToken] = useState(routeToken ? `${routeToken}${routeKey ? `#k=${routeKey}` : ""}` : "");
  const [result, setResult] = useState<VerifyResult | null>(null);
  const [err, setErr] = useState("");
  const [askServer, setAskServer] = useState(false);
  const [scanning, setScanning] = useState(false);
  const serverVerdictRef = useRef<HTMLHeadingElement>(null);

  const preview = useQuery({
    queryKey: ["share", routeToken],
    queryFn: async () => {
      const s = await api.get<{ expiresAt: string; blob?: ShareBlob }>(
        // Mã hoá: liên kết kiểu /verify/..%2F..%2Fadmin%2Faudit từng khiến trình duyệt
        // gửi kèm token của người đang đăng nhập sang tuyến khác (W-08).
        `/verify/share/${encodeURIComponent(routeToken ?? "")}`);
      // Máy chủ không biết có bao nhiêu văn bằng: đếm từ bản trình bày sau khi giải mã bằng khoá trong liên kết.
      let vcCount: number | null = null;
      if (routeKey && s.blob) {
        try {
          const p = await openPresentation(s.blob, routeKey);
          const vp = isRecord(p.vp) ? p.vp : p;
          if (Array.isArray(vp.verifiableCredential)) vcCount = vp.verifiableCredential.length;
        } catch { /* khoá sai: để bước Xác minh báo lỗi cụ thể */ }
      }
      return { expiresAt: s.expiresAt, vcCount };
    },
    enabled: Boolean(routeToken),
    retry: false,
  });

  const run = useMutation({
    mutationFn: async (input: string) => {
      const { token: t, key } = parseShareInput(input);
      if (!key) throw new Error("Liên kết thiếu khoá giải mã (#k=…). Hãy dùng đúng liên kết hoặc mã QR người sở hữu gửi.");
      let share: { blob: ShareBlob };
      try {
        share = await api.get<{ blob: ShareBlob }>(`/verify/share/${encodeURIComponent(t)}`);
      } catch (e) {
        if (e instanceof ApiError && e.status === 410) {
          throw new Error("Liên kết đã hết hạn hoặc đã bị người giữ văn bằng thu hồi; nội dung đã bị xoá khỏi máy chủ.");
        }
        throw e;
      }
      // Giải mã NGAY TRÊN MÁY người xác minh; sửa bản mã thì AES-GCM báo lỗi ở đây.
      let p: Record<string, unknown>;
      try {
        p = await openPresentation(share.blob, key);
      } catch {
        throw new Error("Không giải mã được bản trình bày — khoá trong liên kết sai, hoặc bản mã đã bị sửa.");
      }
      // Gói v2 có bằng chứng để trình duyệt tự xác minh; gói cũ (chính là VP) thì chỉ có kết quả máy chủ.
      const isV2 = p.v === 2 && isRecord(p.vp) && Array.isArray(p.evidence);
      const vp = isV2 ? (p.vp as Record<string, unknown>) : p;
      let client: ClientReport | null = null;
      if (isV2) {
        client = await verifyPayload(p as unknown as SharePayload, chainViews());
      }
      // Đã đăng nhập (mọi vai trò) thì lưu vào lịch sử của chính mình, không thì chỉ kiểm tra.
      // Máy chủ chạy 7 bước trên bản rõ này rồi bỏ đi — chỉ lưu báo cáo. Kết luận chính là của trình duyệt.
      const canRecord = !!wallet;
      let server: VerificationReport | null = null;
      let serverErr: string | null = null;
      try {
        // Mặc định KHÔNG gửi bản trình bày (bản rõ) lên máy chủ; chỉ gửi khi người xác minh bật tuỳ chọn.
        if (askServer) {
          server = await api.post<VerificationReport>(`/verify/share/${encodeURIComponent(t)}${canRecord ? "/record" : ""}`, { vp });
        } else if (!client) {
          throw new Error("Liên kết tạo bằng phiên bản cũ, chỉ máy chủ kiểm được: hãy bật “Gửi bản trình bày lên máy chủ để lấy báo cáo tham khảo”.");
        }
      } catch (e) {
        serverErr = e instanceof ApiError && e.status === 410
          ? "Liên kết đã hết hạn hoặc đã bị người giữ văn bằng thu hồi; nội dung đã bị xoá khỏi máy chủ."
          : (e as Error).message;
        if (!client) throw new Error(serverErr);
      }
      return {
        client, server, serverErr, legacy: !isV2, vp,
        evidence: isV2 ? (p.evidence as SharePayload["evidence"]) : [],
        holderPublicKeyHex: isV2 && typeof p.holderPublicKeyHex === "string" ? p.holderPublicKeyHex : undefined,
      } as VerifyResult;
    },
    onSuccess: (r) => { setResult(r); setErr(""); },
    onError: (e) => { setErr((e as Error).message); setResult(null); },
  });

  // Kết quả vừa về thì đưa focus tới kết luận.
  useEffect(() => {
    if (result) verdictRef.current?.focus();
  }, [result]);

  return (
    <div className="max-w-4xl space-y-10">
      <header>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">Xác minh văn bằng</h1>
        <p className="mt-2 text-muted max-w-prose">
          Dán liên kết hoặc quét mã QR người học gửi cho bạn. Trình duyệt của bạn tự giải mã văn bằng rồi đối chiếu bảy bước
          với sổ đăng ký trên chuỗi.
        </p>
      </header>

      <section className="sheet p-5">
        <form className="flex flex-col sm:flex-row sm:items-end gap-3"
          onSubmit={(e) => { e.preventDefault(); run.mutate(token.trim()); }}>
          <div className="flex-1 min-w-0">
            <label className="label" htmlFor={inputId}>Liên kết chia sẻ</label>
            <input id={inputId} className="input hex" value={token} onChange={(e) => setToken(e.target.value)}
              placeholder="…/verify/<mã>#k=<khoá>" />
          </div>
          <button className="btn-primary" disabled={run.isPending || token.trim().length < 8}>
            {run.isPending ? "Đang xác minh…" : "Xác minh"}
          </button>
          <button type="button" className="btn-secondary" disabled={run.isPending} onClick={() => setScanning(true)}>
            Quét mã QR
          </button>
        </form>
        {scanning && (
          <QrScanner
            onClose={() => setScanning(false)}
            onResult={(v) => { setScanning(false); setToken(v); run.mutate(v); }}
          />
        )}
        <label className="mt-3 flex items-start gap-2 text-sm text-muted">
          <input type="checkbox" className="mt-1" checked={askServer} onChange={(e) => setAskServer(e.target.checked)} />
          <span>Gửi bản trình bày lên máy chủ để lấy báo cáo tham khảo (mặc định tắt: bản trình bày chỉ được kiểm trong trình duyệt)</span>
        </label>

        {preview.isError && (
          <div className="mt-4"><Alert tone="bad" title="Liên kết không dùng được">
            {(preview.error as Error).message}
          </Alert></div>
        )}
        {preview.data && !result && (
          <p className="mt-4 text-sm text-muted">
            Liên kết còn hạn đến{" "}
            <strong className="font-semibold">{new Date(preview.data.expiresAt).toLocaleString("vi-VN")}</strong>,
            {preview.data.vcCount != null ? `chứa ${preview.data.vcCount} văn bằng. ` : ""}Bấm Xác minh để kiểm đủ bảy bước.
          </p>
        )}
      </section>

      {err && <Alert tone="bad" title="Xác minh thất bại">{err}</Alert>}
      {run.isPending && <Spinner label="Đang đối chiếu với sổ đăng ký trên chuỗi…" />}

      <div aria-live="polite" className="space-y-6">
        {result && <ClientResult result={result} verdictRef={verdictRef} />}
        {result?.server && (
          <details className="sheet p-5">
            <summary className="cursor-pointer font-semibold">Báo cáo của máy chủ (tham khảo)</summary>
            <div className="mt-4">
              <Report report={result.server} verdictRef={serverVerdictRef} />
            </div>
          </details>
        )}
      </div>
    </div>
  );
}

function Report({ report, verdictRef }: { report: VerificationReport; verdictRef: React.RefObject<HTMLHeadingElement> }) {
  const ok = report.overallValid;
  const n = report.credentials.length;
  const [pageRaw, setPage] = useState(0);
  const pages = Math.max(1, Math.ceil(n / PAGE_SIZE));
  const page = Math.min(pageRaw, pages - 1);
  const failIdx = report.checks.findIndex((c) => !c.passed && !c.advisory);
  const failed = failIdx >= 0 ? report.checks[failIdx] : undefined;
  // Hoa văn: seed tính một lần từ báo cáo, không đổi giữa các lần render.
  const firstVcId = report.credentials[0]?.vcId;
  const seed = useMemo(
    () => (n === 1 && firstVcId ? firstVcId : report.vpId),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [report.vpId, firstVcId],
  );
  // Hiệu ứng vẽ chỉ chạy ở lần render đầu của mỗi báo cáo (theo vpId). Render lại
  // cùng vpId thì tắt animate, để hoa văn không bị vẽ lại từ đầu (bản 1 hiện trống).
  const drawnFor = useRef<string | null>(null);
  const animate = drawnFor.current !== report.vpId;
  useEffect(() => {
    drawnFor.current = report.vpId;
  }, [report.vpId]);

  return (
    <div className="space-y-6">
      <section className="sheet shadow-raised p-6 sm:p-8 relative">
        <div className="grid lg:grid-cols-[minmax(0,1fr)_220px] gap-8">
          <div>
            <div className="flex gap-4 items-start">
              <span
                className={`w-11 h-11 shrink-0 rounded-full grid place-items-center ${ok ? "bg-success-soft text-success" : "bg-son-tint text-son"}`}
              >
                {ok ? <IconCheck className="w-6 h-6" /> : <IconCross className="w-6 h-6" />}
              </span>
              <div className="min-w-0">
                <h2
                  ref={verdictRef}
                  tabIndex={-1}
                  className={`text-3xl font-bold tracking-tight ${ok ? "text-ink" : "text-son"}`}
                >
                  {ok ? (n > 1 ? `${n} văn bằng đều thật` : "Văn bằng thật") : "Không xác minh được"}
                </h2>
                {ok ? (
                  <p className="mt-2 text-lg text-ink-2 max-w-[52ch]">
                    Còn hiệu lực. Đã đối chiếu với sổ đăng ký trên chuỗi lúc {new Date(report.verifiedAt).toLocaleString("vi-VN")}.
                  </p>
                ) : (
                  <p className="mt-2 text-lg text-ink-2 max-w-[52ch]">
                    {failed
                      ? <>Bước {failIdx + 1} không đạt: {checkLabel(failed.name)}. {failed.detail}</>
                      : "Có bước kiểm không đạt."}
                  </p>
                )}
              </div>
            </div>

            <ol className="rounded-sheet border border-rule overflow-hidden mt-5">
              {report.checks.map((c, i) => {
                const flagged = !c.passed;
                return (
                  <li
                    key={c.name}
                    className="grid grid-cols-[1.75rem_minmax(0,1fr)_auto] gap-3 px-4 py-3 border-t border-rule first:border-t-0 items-center"
                  >
                    <span className="text-muted tabular-nums">{i + 1}</span>
                    <div className="min-w-0">
                      <p className="font-semibold">{checkLabel(c.name)}</p>
                      {(flagged || c.advisory) && c.detail && (
                        <p className="mt-0.5 text-sm text-muted break-words">{c.detail}</p>
                      )}
                      {c.advisory && !c.passed && (
                        <p className="text-sm text-muted">Không ảnh hưởng kết quả xác minh.</p>
                      )}
                    </div>
                    {c.passed ? (
                      <Badge tone="ok">Đạt</Badge>
                    ) : c.advisory ? (
                      <Badge tone="warn">Cần lưu ý</Badge>
                    ) : (
                      <Badge tone="bad">Không đạt</Badge>
                    )}
                  </li>
                );
              })}
            </ol>
          </div>

          <div className="relative lg:self-start">
            <div className="max-w-full">
              <Rosette seed={seed} size={220} animate={animate} title="Hoa văn đối chiếu của văn bằng" />
            </div>
            <p className="mt-4 text-sm text-muted">
              Người học mở văn bằng này trong ví sẽ thấy đúng hoa văn này.
            </p>
            {ok && (
              <div className="absolute top-0 right-4 lg:-top-4 lg:-right-4">
                <Seal size={130} animate={animate} />
              </div>
            )}
          </div>
        </div>
      </section>

      <Section title="Văn bằng trong bản trình bày">
        {n ? (
          <ul className="border-t border-rule">
            {report.credentials.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((c) => (
              <li key={c.vcId} className="flex items-start gap-4 border-b border-rule py-4 last:border-b-0">
                <Rosette seed={c.vcId} size={56} />
                <div className="min-w-0 flex-1">
                  <h3 className="text-base font-semibold">{c.typeLabel}</h3>
                  <p className="mt-1 text-sm text-muted">Cấp bởi <Mono value={c.issuerDid} /></p>
                  {statusListUrl(c.issuerDid) && (
                    <p className="mt-1 text-sm">
                      <a className="link" href={statusListUrl(c.issuerDid)!} target="_blank" rel="noreferrer">
                        Danh sách trạng thái (W3C)
                      </a>
                    </p>
                  )}
                  {c.status === "unknown" && (
                    <p className="mt-1 text-sm text-muted">Không đọc được trạng thái trên chuỗi lúc này.</p>
                  )}
                  {c.replacedBy && (
                    <p className="mt-2 rounded-ctrl bg-warning-soft text-ink p-2 text-sm">
                      Văn bằng này đã được cấp lại. Bản mới: <Mono value={c.replacedBy} />
                    </p>
                  )}
                </div>
                <StatusBadge status={c.status} />
              </li>
            ))}
          </ul>
        ) : <Empty title="Bản trình bày không chứa văn bằng nào" />}
        <Pager page={page} pages={pages} hasNext={page < pages - 1} onPage={setPage} />
        <dl className="space-y-3 mt-4">
          <Row label="Người trình bày"><Mono value={report.holderDid} /></Row>
          <Row label="Mã bản trình bày"><Mono value={report.vpId} /></Row>
        </dl>
      </Section>
    </div>
  );
}
