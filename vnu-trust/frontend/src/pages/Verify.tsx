import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, ApiError, type VerificationReport } from "../lib/api";
import { useWallet } from "../hooks/useWallet";
import { useTitle } from "../hooks/useTitle";
import { openPresentation, parseShareInput } from "../lib/vcStore";
import type { ShareBlob } from "../lib/vcCrypto";
import { chainViews, statusOf, verifyPayload, type VcStatus,type CheckFact, type CheckGroup, type ClientCheck, type ClientReport, type SharePayload } from "../lib/verify";
import { cardOf, ownChecksOf, summarizeStates, type ContentNote } from "../lib/verifyView";
import { apiErrorEn, checkDetailEn, checkNameEn, factLabelEn, factValueEn, STATUS_EN, summarizeStatesEn, typeLabelEn } from "../lib/verifyEn";
import { LangProvider, useLangChoice, useT, type Lang } from "../hooks/useLang";
import type { CheckId } from "../lib/checks";
import { seenOf, markSeen } from "../lib/vpSeen";
import { statusBase } from "../lib/vcBuild";
import { subjectName } from "../lib/vcDisplay";
import CredentialFields from "../components/CredentialFields";
import { Alert, Spinner, Mono, Empty, Row, StatusBadge, Badge, Section } from "../components/ui";
import { IconCheck, IconCross } from "../components/icons";
import Rosette from "../components/Rosette";
import Seal from "../components/Seal";
import SuccessorNote from "../components/SuccessorNote";
import QrScanner from "../components/QrScanner";
import Pager from "../components/Pager";
import BulkVerify from "../components/BulkVerify";
import { TabBar, TabPanel, useTabs } from "../components/Tabs";
import { PAGE_SIZE } from "../lib/pageSize";
import { maskLabel, VC_TYPES } from "../lib/constants";

// Tên bước do máy chủ trả về sang nhãn dễ hiểu; không khớp thì hiện nguyên tên.
const CHECK_LABEL: Record<string, string> = {
  "Tải VP từ IPFS": "Lấy được bản trình bày đã mã hoá",
  "Toàn vẹn nội dung VP": "Bản trình bày còn nguyên vẹn",
  "Chữ ký của người trình bày": "Chữ ký của người trình bày hợp lệ",
  "DID người trình bày còn hiệu lực": "Danh tính người trình bày còn hoạt động",
  "Tất cả chứng chỉ còn hiệu lực": "Văn bằng chưa bị thu hồi, tạm ngưng hay hết hạn",
  "Thuộc tính được tiết lộ khớp văn bằng": "Thuộc tính được tiết lộ khớp văn bằng đã ký",
  "Nội dung văn bằng khớp bản neo trên chuỗi": "Nội dung văn bằng khớp gốc Merkle đã neo trên chuỗi",
};
const CHECK_LABEL_EN: Record<string, string> = {
  "Tải VP từ IPFS": "Encrypted presentation retrieved",
  "Toàn vẹn nội dung VP": "Presentation unchanged",
  "Chữ ký của người trình bày": "Presenter's signature is valid",
  "DID người trình bày còn hiệu lực": "Presenter's DID is active",
  "Tất cả chứng chỉ còn hiệu lực": "Credentials not revoked, suspended or expired",
  "Thuộc tính được tiết lộ khớp văn bằng": "Disclosed attributes match the signed credential",
  "Nội dung văn bằng khớp bản neo trên chuỗi": "Credential content matches the Merkle root on chain",
};

/** Lỗi có sẵn hai ngôn ngữ; lỗi khác (của máy chủ) chỉ có tiếng Việt nên bản tiếng Anh dùng câu chung theo mã trạng thái. */
class BiError extends Error {
  constructor(vi: string, readonly en: string) { super(vi); }
}
interface BiText { vi: string; en: string }
const biOf = (e: unknown): BiText => ({
  vi: (e as Error).message,
  en: e instanceof BiError ? e.en : e instanceof ApiError ? apiErrorEn(e.status) : "Something went wrong. Please try again.",
});
const goneError = () => new BiError("Liên kết đã hết hạn hoặc đã bị người giữ văn bằng thu hồi; nội dung đã bị xoá khỏi máy chủ.",
  "This link has expired, or the holder has withdrawn it. Its content was deleted from the server.");

/** DID của đơn vị cấp kết thúc bằng địa chỉ ví → đường dẫn danh sách trạng thái công khai (thu hồi). */
function statusListUrl(issuerDid: string): string | null {
  const m = issuerDid.match(/(0x[0-9a-fA-F]{64})$/);
  return m ? `${statusBase()}/status/${m[1]!.toLowerCase()}/revocation` : null;
}

export interface VerifyResult {
  client: ClientReport | null;
  server: VerificationReport | null;
  serverErr: BiText | null;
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
  const { t, dateTime } = useT();
  const [open, setOpen] = useState(false);
  return (
    <details className="mt-1" onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary className="cursor-pointer text-sm text-muted select-none">{t("Chi tiết", "Details")}</summary>
      {open && (
        <dl className="mt-2 space-y-1.5">
          {facts.map((f, k) => (
            <Row key={k} label={t(f.label, factLabelEn(f.label))}>
              {f.kind === "hex" ? <Mono value={f.value} />
                : f.kind === "time" ? dateTime(f.value)
                  : t(f.value, factValueEn(f.label, f.value))}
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
  const { t } = useT();
  const [open, setOpen] = useState(false);
  return (
    <details className="mt-2" onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary className="cursor-pointer text-sm text-son select-none">{t("Xem nội dung được khai (CHƯA xác thực)", "Show claimed content (NOT verified)")}</summary>
      {open && (
        <div className="mt-2 rounded-sheet border border-son p-3">
          <p className="mb-2 text-sm font-semibold text-son">
            {t("Chưa xác thực: có thể đã bị sửa hoặc làm giả. Không dùng để kết luận.", "Not verified: it may have been altered or forged. Do not rely on it.")}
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
function CredentialContent({ vc, note, validity, label }: {
  vc: Record<string, unknown>; note: ContentNote; validity: boolean | null; label?: string;
}) {
  const { t } = useT();
  if (note !== "ok") {
    return (
      <div className="mt-3">
        <Note>
          {note === "unknownIssuer"
            ? t("Chưa hiện nội dung: chưa kiểm xong đơn vị cấp.", "Content hidden: the issuer has not been fully checked.")
            : note === "vpOnly"
              ? t("Không hiện nội dung: bản trình bày không nguyên vẹn (xem mục Người xuất trình).", "Content hidden: the presentation is not intact (see Presenter).")
              : t("Không hiện nội dung: văn bằng không qua phép kiểm toàn vẹn hoặc đơn vị cấp.", "Content hidden: the credential failed the integrity or issuer checks.")}
        </Note>
        <UnverifiedContent vc={vc} />
      </div>
    );
  }
  return (
    <div className="mt-3">
      <p className={`mb-2 text-sm ${validity === true ? "text-muted" : "text-son"}`}>
        {validity === true ? t("Nội dung đã xác thực.", "Content verified.")
          : validity === null ? t("Nội dung đã xác thực · chưa kiểm được hiệu lực với chuỗi", "Content verified · validity not checked with the blockchain yet")
            : `${t("Nội dung đã xác thực", "Content verified")} · ${label ?? t("không còn hiệu lực", "no longer valid")}`}
      </p>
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

/** Một dòng phép kiểm; dùng chung cho chi tiết thẻ văn bằng và mục Người xuất trình. */
function CheckRow({ c, client }: { c: ClientCheck; client: ClientReport }) {
  const { t, dateTime } = useT();
  return (
    <li className="grid grid-cols-[minmax(0,1fr)_auto] gap-3 px-4 py-3 border-t border-rule first:border-t-0 items-center">
      <div className="min-w-0">
        <p className="font-semibold">
          {t(c.name, checkNameEn(c))}
          {c.advisory && <Note as="span" className="ml-2 font-normal">{t("(tham khảo)", "(for reference)")}</Note>}
        </p>
        {c.id === "root-anchored" && c.passed === true && c.vcId
          && client.anchoredAtByVcId?.[c.vcId] !== undefined && client.vcTypeByVcId[c.vcId] !== undefined && (
          <Note className="mt-0.5 break-words">
            {t(`Neo lúc ${new Date(client.anchoredAtByVcId[c.vcId]! * 1000).toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" })} ${new Date(client.anchoredAtByVcId[c.vcId]! * 1000).toLocaleDateString("vi-VN")}; khi đó đơn vị có quyền cấp loại ${VC_TYPES.find((t) => t.bit === client.vcTypeByVcId[c.vcId!])?.label ?? `#${client.vcTypeByVcId[c.vcId]}`} (chuỗi đã kiểm lúc neo)`,
              `Anchored at ${dateTime(client.anchoredAtByVcId[c.vcId]! * 1000)}; the issuer had the right to issue this type at that time (${typeLabelEn(maskLabel(client.vcTypeByVcId[c.vcId]!))}), as checked by the blockchain`)}
          </Note>
        )}
        {(c.passed !== true || c.advisory) && (
          <Note className="mt-0.5 break-words">{t(c.detail, checkDetailEn(c))}</Note>
        )}
        {c.advisory && c.passed === false && (
          <Note>{t("Không ảnh hưởng kết luận chính.", "Does not affect the main result.")}</Note>
        )}
        {c.facts && c.facts.length > 0 && <CheckFacts facts={c.facts} />}
      </div>
      {c.passed === true ? <Badge tone="ok">{t("Đạt", "Passed")}</Badge>
        : c.passed === null ? <Badge tone={c.advisory ? "muted" : "warn"}>{t("Không kiểm được", "Not checked")}</Badge>
          : <Badge tone={c.advisory ? "warn" : "bad"}>{c.advisory ? t("Cần lưu ý", "Attention") : t("Không đạt", "Failed")}</Badge>}
    </li>
  );
}

/**
 * Chi tiết mọi phép kiểm của MỘT văn bằng (credential, đơn vị cấp, lô, tham khảo), thu gọn mặc định.
 * Chỉ dựng nội dung khi mở để trang không nặng theo số văn bằng.
 */
function VcDetails({ checks, client }: { checks: ClientCheck[]; client: ClientReport }) {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  return (
    <details className="mt-3" onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary className="cursor-pointer text-sm text-muted select-none">{t("Xem chi tiết phép kiểm", "Show all checks")}</summary>
      {open && (
        <ul className="rounded-sheet border border-rule overflow-hidden mt-2">
          {checks.map((c, i) => <CheckRow key={`${c.scopeKey ?? ""}-${c.id}-${i}`} c={c} client={client} />)}
        </ul>
      )}
    </details>
  );
}

/** Kết luận chính: do CHÍNH TRÌNH DUYỆT này tính, hỏi thẳng chuỗi; máy chủ chỉ là đối chiếu phụ. */
export function ClientResult({ result, verdictRef }: { result: VerifyResult; verdictRef: React.RefObject<HTMLHeadingElement> }) {
  const { client, server, serverErr, legacy, vp } = result;
  const { t, lang, date, dateTime } = useT();
  const vcs = Array.isArray(vp.verifiableCredential) ? (vp.verifiableCredential as unknown[]) : [];
  const disagree = client !== null && client.overallValid !== null && server !== null
    && server.overallValid !== client.overallValid;
  const [pageRaw, setPage] = useState(0);
  const pages = Math.max(1, Math.ceil(vcs.length / PAGE_SIZE));
  const page = Math.min(pageRaw, pages - 1);
  const vcIdAt = (v: unknown, i: number) => (isRecord(v) && typeof v.id === "string" ? v.id : `#${i + 1}`);
  // Tóm tắt đếm trạng thái: chỉ từ phép của chính văn bằng (không gồm phép của người xuất trình, đã có ở mục riêng).
  const statusByCard: Record<string, VcStatus> = {};
  if (client) {
    for (const id of Object.keys(client.statusByVcId ?? {})) statusByCard[id] = statusOf(ownChecksOf(client, id), []);
  }
  // Họ tên người trình bày: chỉ lấy từ văn bằng có nội dung xác thực (đơn vị cấp đã ký lên họ tên).
  const holderNames = [...new Set(vcs.flatMap((v, i) =>
    client?.authenticByVcId?.[vcIdAt(v, i)] === true ? [subjectName(v)].filter(Boolean) : []))];

  // Thời điểm thu hồi (nếu phép kiểm đã ghi) để hiện cạnh lý do.
  const revokedAt = (id: string): string | undefined =>
    client?.checks.find((c) => c.vcId === id && c.facts?.some((f) => f.label === "Thời điểm thu hồi"))
      ?.facts?.find((f) => f.label === "Thời điểm thu hồi")?.value;

  const content = vcs.length > 0 && (
    <Section title={t("Văn bằng trong bản trình bày", "Credentials in this presentation")}>
      <ul className="border-t border-rule">
        {vcs.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((v, j) => {
          const i = page * PAGE_SIZE + j;
          const vc = isRecord(v) ? v : {};
          const id = vcIdAt(v, i);
          const from = typeof vc.validFrom === "string" ? Date.parse(vc.validFrom) : NaN;
          // Mọi thứ thẻ hiện (tên, đơn vị, nhóm, ghi chú nội dung) do cardOf tính; ở đây chỉ trình bày.
          const card = cardOf(client, vc, id);
          const st = card.status;
          const vcType = client?.vcTypeByVcId?.[id];
          const typeEn = vcType === undefined ? "Credential (type not confirmed on chain)" : typeLabelEn(maskLabel(vcType));
          const own = card.own;
          // Lô lấy từ chính phép kiểm của văn bằng này (địa chỉ trong bằng chứng), không theo vc.issuer.
          const batchKey = own.find((c) => c.scope === "batch" && c.scopeKey)?.scopeKey;
          const batchRoot = batchKey?.split("|")[0];
          const batchCount = own.find((c) => c.scope === "batch" && c.id === "root-anchored")
            ?.facts?.find((f) => f.label === "Số văn bằng trong lô")?.value;
          const advisories = own.filter((c) => c.advisory);
          const advisoryBad = advisories.filter((c) => c.passed !== true);
          const lines: Array<{ title: string; g: CheckGroup }> = [
            { title: t("Toàn vẹn", "Integrity"), g: "integrity" }, { title: t("Đơn vị cấp", "Issuer"), g: "issuer" }, { title: t("Hiệu lực", "Validity"), g: "validity" },
          ];
          return (
            <li key={`${id}-${i}`} className="flex flex-col sm:flex-row items-start gap-4 border-b border-rule py-4 last:border-b-0">
              <Rosette seed={id} size={56} />
              <div className="min-w-0 flex-1 w-full">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <h3 className="text-base font-semibold">{t(card.title, typeEn)}</h3>
                  {st && <Badge tone={st.state === "valid" ? "ok" : st.state === "unknown" ? "muted" : "bad"}>{t(st.label, STATUS_EN[st.label] ?? st.label)}</Badge>}
                </div>
                {lang === "en" && card.title !== maskLabel(vcType ?? 0) && client?.authenticByVcId?.[id] === true && (
                  <p className="mt-1 text-sm text-muted">Name as signed by the issuer: <span lang="vi">{card.title}</span></p>
                )}
                {card.description && (
                  <p className="mt-1 text-sm text-muted" lang="vi">{card.description}</p>
                )}
                {card.issuerLine?.kind === "verified" && (
                  <p className="mt-1 text-sm text-muted">
                    {t("Đơn vị cấp:", "Issuer:")}{" "}
                    {card.issuerLine.name
                      ? <><span className="font-semibold text-ink">{card.issuerLine.name}</span>{card.issuerLine.code ? ` · ${t("mã", "code")} ${card.issuerLine.code}` : ""}</>
                      : <Mono value={card.issuerLine.issuer} />}
                  </p>
                )}
                {card.issuerLine?.kind === "claimed" && (
                  <p className="mt-1 text-sm text-muted">
                    {t("Đơn vị cấp khai:", "Claimed issuer:")} <Mono value={card.issuerLine.issuer} /> <Note as="span">{t("(chưa xác thực)", "(not verified)")}</Note>
                  </p>
                )}
                <SuccessorNote address={card.successor?.address} name={card.successor?.name} />
                {client && batchRoot && (
                  <p className="mt-1 text-sm text-muted">
                    {t("Lô:", "Batch:")} <Mono value={batchRoot} />{batchCount ? t(` · ${batchCount} văn bằng trong lô trên chuỗi`, ` · ${batchCount} credential(s) in this batch on chain`) : ""}
                  </p>
                )}
                {!Number.isNaN(from) && (
                  <p className="mt-1 text-sm text-muted">{t("Có hiệu lực từ ngày", "Valid from")} {date(from)}</p>
                )}
                {client && (
                  <dl className="mt-2 space-y-1">
                    {lines.map(({ title, g }) => {
                      const { s, first } = card.groups.find((x) => x.group === g)!;
                      const at = revokedAt(id);
                      const failText = g === "validity" && st && st.state !== "valid"
                        ? `${t(st.reason, st.check ? checkDetailEn(st.check) : "")}${at ? t(` (thu hồi lúc ${dateTime(at)})`, ` (revoked at ${dateTime(at)})`) : ""}`
                        : first ? t(`${first.name}: ${first.detail}`, `${checkNameEn(first)}: ${checkDetailEn(first)}`) : "";
                      return (
                        <div key={g} className="flex flex-wrap items-baseline gap-x-2 text-sm">
                          <dt className="w-24 shrink-0 font-semibold">{title}</dt>
                          <dd className="min-w-0 flex-1 break-words">
                            {s === true ? <Badge tone="ok">{g === "validity" ? t("Còn hiệu lực", "Valid") : t("Đạt", "Passed")}</Badge>
                              : s === null ? <><Badge tone="warn">{t("Chưa kiểm được", "Not checked")}</Badge>{first && <Note as="span" className="ml-2">{t(first.name, checkNameEn(first))}</Note>}</>
                                : <><Badge tone="bad">{t("Không đạt", "Failed")}</Badge><span className="ml-2 text-son">{failText}</span></>}
                          </dd>
                        </div>
                      );
                    })}
                    {advisoryBad.length > 0 && (
                      <div className="flex flex-wrap items-baseline gap-x-2 text-sm">
                        <dt className="w-24 shrink-0 text-muted">{t("Tham khảo", "Reference")}</dt>
                        <dd className="min-w-0 flex-1 break-words text-muted">
                          {advisoryBad.map((c) => `${t(c.name, checkNameEn(c))}${c.passed === null ? t(" (chưa kiểm được)", " (not checked)") : t(" (cần lưu ý)", " (attention)")}`).join("; ")}
                        </dd>
                      </div>
                    )}
                  </dl>
                )}
                <CredentialContent vc={vc} note={card.contentNote} validity={card.groups.find((x) => x.group === "validity")!.s} label={st && t(st.label, STATUS_EN[st.label] ?? st.label)} />
                {client && own.length > 0 && <VcDetails checks={own} client={client} />}
              </div>
            </li>
          );
        })}
      </ul>
      <Pager page={page} pages={pages} hasNext={page < pages - 1} onPage={setPage} />
      {typeof vp.holder === "string" && !client && (
        <dl className="space-y-3 mt-4">
          <Row label={t("Người trình bày", "Presenter")}><Mono value={vp.holder} /></Row>
        </dl>
      )}
    </Section>
  );

  // Mục "Người xuất trình": chỉ đọc kết quả các phép kiểm đã có trong client.checks, không kiểm lại.
  const checkOf = (id: CheckId) => client?.checks.find((c) => c.id === id);
  const sigPassed = [checkOf("holder-signature")?.passed];
  const sigKeyState: boolean | null = sigPassed.some((p) => p === false) ? false : sigPassed.every((p) => p === true) ? true : null;
  const didActive = checkOf("holder-did-active")?.passed;
  // Phép của cả bản trình bày ngoài 2 phép đã tóm ở trên: chỉ hiện khi chưa đạt.
  const SUMMARISED: CheckId[] = ["holder-signature", "holder-did-active"];
  const presenterBad = client?.checks.filter((c) => c.scope === "presentation" && !SUMMARISED.includes(c.id) && c.passed !== true) ?? [];
  const vpCreated = (vp.proof as { created?: unknown } | undefined)?.created ?? vp.created;
  const createdMs = typeof vpCreated === "string" ? Date.parse(vpCreated) : NaN;
  const vpProof = (vp.proof ?? {}) as { domain?: unknown; challenge?: unknown };
  const audienceOf = typeof vpProof.domain === "string" && vpProof.domain !== "" ? vpProof.domain : "";
  const challengeOf = typeof vpProof.challenge === "string" && vpProof.challenge !== "" ? vpProof.challenge : "";
  const presenter = client && (
    <Section title={t("Người xuất trình", "Presenter")}>
      <dl className="space-y-3">
        <Row label="DID">{typeof vp.holder === "string" ? <Mono value={vp.holder} /> : t("không rõ", "unknown")}</Row>
        <Row label={t("Khoá đã ký bản trình bày", "Key that signed the presentation")}>
          {result.holderPublicKeyHex ? <Mono value={result.holderPublicKeyHex} /> : t("không rõ", "unknown")}
        </Row>
        <Row label={t("Thời điểm tạo bản trình bày", "Presentation created at")}>
          {Number.isNaN(createdMs) ? t("không rõ", "unknown") : dateTime(createdMs)}
        </Row>
        {audienceOf && (
          <Row label={t("Dành cho", "Addressed to")}>
            <span className="break-all">{audienceOf}</span>
            {checkOf("vp-audience")?.passed === true && <span className="ml-2"><Badge tone="ok">{t("Đạt (tham khảo)", "Passed (for reference)")}</Badge></span>}
          </Row>
        )}
        {challengeOf && (
          <Row label={t("Mã dùng một lần", "One-time code")}>
            <span className="hex" title={challengeOf}>{challengeOf.slice(0, 8)}…</span>
            {checkOf("vp-challenge-unused")?.passed === true && <span className="ml-2"><Badge tone="ok">{t("Đạt (tham khảo)", "Passed (for reference)")}</Badge></span>}
          </Row>
        )}
        {holderNames.length > 0 && (
          <Row label={t("Họ tên", "Full name")}>
            {holderNames.join("; ")}
            <Note as="span" className="block">
              {holderNames.length > 1 ? t("Các văn bằng ghi họ tên khác nhau, cần đối chiếu thêm.", "The credentials show different names; please check further.") : t("Theo văn bằng đã được đơn vị cấp ký.", "As stated in the credential signed by the issuer.")}
            </Note>
          </Row>
        )}
        <Row label={t("Chữ ký và khoá", "Signature and key")}>
          {sigKeyState === true ? <Badge tone="ok">{t("Đạt", "Passed")}</Badge> : sigKeyState === false ? <Badge tone="bad">{t("Không đạt", "Failed")}</Badge> : <Badge tone="muted">{t("Chưa kiểm xong", "Not checked yet")}</Badge>}
        </Row>
        <Row label={t("DID còn hoạt động", "DID is active")}>
          {didActive === true ? <Badge tone="ok">{t("Đạt", "Passed")}</Badge> : didActive === false ? <Badge tone="bad">{t("Không đạt", "Failed")}</Badge> : <Badge tone="muted">{t("Không đọc được chuỗi", "Blockchain did not answer")}</Badge>}
        </Row>
      </dl>
      <Note className="mt-4">
        {t("Chữ ký chỉ cho biết người tạo liên kết giữ khoá; liên kết có thể đã được chuyển tiếp. Ghi “dành cho” chỉ là thông tin người học ký kèm; không ngăn chuyển tiếp.",
          "The signature only shows that whoever created the link holds the key; the link may have been forwarded. “Addressed to” is information the holder signed; it does not prevent forwarding.")}
      </Note>
      {presenterBad.length > 0 && (
        <ul className="mt-4 rounded-sheet border border-rule overflow-hidden">
          {presenterBad.map((c, i) => <CheckRow key={`${c.id}-${i}`} c={c} client={client!} />)}
        </ul>
      )}
    </Section>
  );

  if (!client) {
    return (
      <div className="space-y-6">
        <Alert tone="warn" title={t("Chưa có kết quả từ trình duyệt", "No result from your browser")}>
          {t("Liên kết tạo bằng phiên bản cũ — chỉ có kết quả của máy chủ.", "This link was created by an older version; only the server can check it.")}
          {serverErr ? t(` Máy chủ cũng báo lỗi: ${serverErr.vi}`, ` The server also reported an error: ${serverErr.en}`) : ""}
        </Alert>
        {legacy && content}
      </div>
    );
  }

  const ok = client.overallValid;
  const failed = client.checks.find((c) => c.passed === false && !c.advisory);
  const summary = t(summarizeStates(statusByCard), summarizeStatesEn(statusByCard));
  // Đối chiếu hai nút (chỉ có khi bật nút phụ): nói ngay dưới kết luận là hai nguồn, một nguồn hay lệch nhau.
  const sources = client.checks.find((c) => c.id === "chain-sources");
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
              {ok === true ? (vcs.length > 1 ? t(`${vcs.length} văn bằng đều thật`, `All ${vcs.length} credentials are genuine`) : t("Văn bằng thật", "Genuine credential"))
                : ok === null ? t("Chưa xác minh được đầy đủ với chuỗi", "Not fully verified with the blockchain yet") : t("Không xác minh được", "Verification failed")}
            </h2>
            <p className="mt-2 text-lg text-ink-2 max-w-[52ch]">
              {ok === true && t("Trình duyệt của bạn đã tự kiểm chữ ký, cây Merkle và hỏi thẳng chuỗi.", "Your browser checked the signatures and the Merkle tree itself, and asked the blockchain directly.")}
              {ok === null && t("Có phép kiểm chuỗi chưa trả lời; không được coi là đạt. Thử lại sau.", "Some blockchain checks have no answer yet; this does not count as passed. Try again later.")}
              {ok === false && (failed ? t(`${failed.name}: ${failed.detail}`, `${checkNameEn(failed)}: ${checkDetailEn(failed)}`) : t("Có phép kiểm không đạt.", "A check failed."))}
            </p>
            {summary && <Note className="mt-1">{summary}</Note>}
            {sources && <Note className="mt-1">{t(sources.detail, checkDetailEn(sources))}</Note>}
          </div>
        </div>

      </section>

      {disagree && (
        <Alert tone="warn" title={t("Kết luận khác nhau", "Different results")}>
          {t("Máy chủ và trình duyệt cho kết luận khác nhau — tin kết quả của trình duyệt.", "The server and your browser reached different results. Trust the result from your browser.")}
        </Alert>
      )}
      {serverErr && (
        <Alert tone="warn" title={t("Báo cáo của máy chủ", "Server report")}>{t(serverErr.vi, serverErr.en)}</Alert>
      )}
      {content}
      {presenter}
    </div>
  );
}

/** Trang xác minh công khai: bên xác minh mở liên kết người học gửi là vào thẳng đây. */
export default function Verify() {
  const [lang, setLang] = useLangChoice();
  return <LangProvider lang={lang}><div lang={lang}><VerifyPage lang={lang} setLang={setLang} /></div></LangProvider>;
}

function VerifyPage({ lang, setLang }: { lang: Lang; setLang: (l: Lang) => void }) {
  const { t, dateTime } = useT();
  useTitle(t("Xác minh văn bằng", "Verify a credential"));
  const { token: routeToken } = useParams();
  const { wallet } = useWallet();
  const inputId = useId();
  const verdictRef = useRef<HTMLHeadingElement>(null);
  // P3: khoá giải mã nằm trong FRAGMENT (#k=…) — trình duyệt không gửi phần này lên máy chủ.
  const routeKey = new URLSearchParams(location.hash.slice(1)).get("k");
  const [token, setToken] = useState(routeToken ? `${routeToken}${routeKey ? `#k=${routeKey}` : ""}` : "");
  const [result, setResult] = useState<VerifyResult | null>(null);
  const [err, setErr] = useState<BiText | null>(null);
  const [askServer, setAskServer] = useState(false);
  const [scanning, setScanning] = useState(false);
  const serverVerdictRef = useRef<HTMLHeadingElement>(null);

  // Mã hoá: liên kết kiểu /verify/..%2F..%2Fadmin%2Faudit từng khiến trình duyệt
  // gửi kèm token của người đang đăng nhập sang tuyến khác (W-08).
  const fetchShare = (id: string) => api.getAnonymous<{ expiresAt: string; blob: ShareBlob }>(`/verify/share/${encodeURIComponent(id)}`);
  // Bản vừa tải cho phần xem trước: lượt bấm Xác minh đầu tiên dùng lại (trong 60 giây) thay vì tải lần nữa.
  // Bấm lại thì tải mới; trạng thái chuỗi luôn đọc mới.
  const loaded = useRef<{ id: string; at: number; share: ReturnType<typeof fetchShare> } | null>(null);

  const preview = useQuery({
    queryKey: ["share", routeToken],
    queryFn: async () => {
      const share = fetchShare(routeToken ?? "");
      loaded.current = { id: routeToken ?? "", at: performance.now(), share };
      share.catch(() => { if (loaded.current?.share === share) loaded.current = null; });
      const s = await share;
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
      const { token: id, key } = parseShareInput(input);
      if (!key) throw new BiError("Liên kết thiếu khoá giải mã (#k=…). Hãy dùng đúng liên kết hoặc mã QR người sở hữu gửi.", "The link has no decryption key (#k=…). Use the exact link or QR code the holder sent you.");
      const kept = loaded.current;
      loaded.current = null;
      let share: { blob: ShareBlob };
      try {
        share = await (kept?.id === id && performance.now() - kept.at < 60_000 ? kept.share : fetchShare(id));
      } catch (e) {
        throw e instanceof ApiError && e.status === 410 ? goneError() : e;
      }
      // Giải mã NGAY TRÊN MÁY người xác minh; sửa bản mã thì AES-GCM báo lỗi ở đây.
      let p: Record<string, unknown>;
      try {
        p = await openPresentation(share.blob, key);
      } catch {
        throw new BiError("Không giải mã được bản trình bày — khoá trong liên kết sai, hoặc bản mã đã bị sửa.", "The presentation could not be decrypted: the key in the link is wrong, or the encrypted data was altered.");
      }
      // Gói v2 có bằng chứng để trình duyệt tự xác minh; gói cũ (chính là VP) thì chỉ có kết quả máy chủ.
      const isV2 = p.v === 2 && isRecord(p.vp) && Array.isArray(p.evidence);
      const vp = isV2 ? (p.vp as Record<string, unknown>) : p;
      let client: ClientReport | null = null;
      if (isV2) {
        const seen = wallet ? seenOf(wallet.address) : undefined;
        client = await verifyPayload(p as unknown as SharePayload, chainViews({ crossCheck: true }), undefined,
          { verifierDid: wallet?.did, seenChallenges: seen });
        // Ghi mã đã thấy sau khi kiểm xong (lần đầu thôi, giữ thời điểm đầu tiên) để lần mở lại sau bị cảnh báo.
        const ch = isRecord(vp.proof) ? vp.proof.challenge : undefined;
        if (wallet && typeof ch === "string" && ch !== "" && !seen?.has(ch)) markSeen(wallet.address, ch, Date.now());
      }
      // Đã đăng nhập (mọi vai trò) thì lưu vào lịch sử của chính mình, không thì chỉ kiểm tra.
      // Máy chủ chạy 7 bước trên bản rõ này rồi bỏ đi — chỉ lưu báo cáo. Kết luận chính là của trình duyệt.
      const canRecord = !!wallet;
      let server: VerificationReport | null = null;
      let serverErr: BiText | null = null;
      try {
        // Mặc định KHÔNG gửi bản trình bày (bản rõ) lên máy chủ; chỉ gửi khi người xác minh bật tuỳ chọn.
        if (askServer) {
          server = canRecord
            ? await api.post<VerificationReport>(`/verify/share/${encodeURIComponent(id)}/record`, { vp })
            : await api.postAnonymous<VerificationReport>(`/verify/share/${encodeURIComponent(id)}`, { vp });
        } else if (!client) {
          throw new BiError("Liên kết tạo bằng phiên bản cũ, chỉ máy chủ kiểm được: hãy bật “Gửi bản trình bày lên máy chủ để lấy báo cáo tham khảo”.",
            "This link was created by an older version and only the server can check it: turn on “Send the presentation to the server for a reference report”.");
        }
      } catch (e) {
        serverErr = biOf(e instanceof ApiError && e.status === 410 ? goneError() : e);
        if (!client) throw new BiError(serverErr.vi, serverErr.en);
      }
      return {
        client, server, serverErr, legacy: !isV2, vp,
        evidence: isV2 ? (p.evidence as SharePayload["evidence"]) : [],
        holderPublicKeyHex: isV2 && typeof p.holderPublicKeyHex === "string" ? p.holderPublicKeyHex : undefined,
      } as VerifyResult;
    },
    onSuccess: (r) => { setResult(r); setErr(null); },
    onError: (e) => { setErr(biOf(e)); setResult(null); },
  });

  // Kết quả vừa về thì đưa focus tới kết luận.
  useEffect(() => {
    if (result) verdictRef.current?.focus();
  }, [result]);

  // Thẻ một / nhiều liên kết: chỉ ở /verify (mở thẳng một liên kết thì không chen thẻ). Thẻ nhiều liên kết dựng lần đầu
  // mới mount rồi giữ nguyên, để chuyển thẻ không huỷ lượt đang chạy.
  const tabs = [{ id: "one", label: t("Một liên kết", "Single link") }, { id: "many", label: t("Nhiều liên kết", "Many links") }];
  const { active, select } = useTabs(tabs);
  const many = !routeToken && active === "many";
  const manyOpened = useRef(false);
  if (many) manyOpened.current = true;

  return (
    <div className="max-w-4xl space-y-10">
      <header>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">{t("Xác minh văn bằng", "Verify a credential")}</h1>
          <button type="button" className="btn-secondary" lang={lang === "vi" ? "en" : "vi"} onClick={() => setLang(lang === "vi" ? "en" : "vi")}>
            {lang === "vi" ? "English" : "Tiếng Việt"}
          </button>
        </div>
        <p className="mt-2 text-muted max-w-prose">
          {t("Dán liên kết hoặc quét mã QR người học gửi cho bạn. Trình duyệt của bạn tự giải mã văn bằng rồi đối chiếu với sổ đăng ký trên chuỗi.",
            "Paste the link or scan the QR code the holder sent you. Your browser decrypts the credential itself, then checks it against the registry on the blockchain.")}
        </p>
      </header>

      {!routeToken && <TabBar tabs={tabs} active={active} onSelect={select} />}
      {!routeToken && manyOpened.current && <div hidden={!many}><TabPanel id="many"><BulkVerify /></TabPanel></div>}

      <div hidden={many} className="space-y-10" {...(routeToken ? {} : { role: "tabpanel", id: "panel-one", "aria-labelledby": "tab-one" })}>
      <section className="sheet p-5">
        <form className="flex flex-col sm:flex-row sm:items-end gap-3"
          onSubmit={(e) => { e.preventDefault(); run.mutate(token.trim()); }}>
          <div className="flex-1 min-w-0">
            <label className="label" htmlFor={inputId}>{t("Liên kết chia sẻ", "Share link")}</label>
            <input id={inputId} className="input hex" value={token} onChange={(e) => setToken(e.target.value)}
              placeholder={t("…/verify/<mã>#k=<khoá>", "…/verify/<code>#k=<key>")} />
          </div>
          <button className="btn-primary" disabled={run.isPending || token.trim().length < 8}>
            {run.isPending ? t("Đang xác minh…", "Verifying…") : t("Xác minh", "Verify")}
          </button>
          <button type="button" className="btn-secondary" disabled={run.isPending} onClick={() => setScanning(true)}>
            {t("Quét mã QR", "Scan QR code")}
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
          <span>{t("Gửi bản trình bày lên máy chủ để lấy báo cáo tham khảo (mặc định tắt: bản trình bày chỉ được kiểm trong trình duyệt)", "Send the presentation to the server for a reference report (off by default: the presentation is only checked in your browser)")}</span>
        </label>

        {preview.isError && (
          <div className="mt-4"><Alert tone="bad" title={t("Liên kết không dùng được", "This link cannot be used")}>
            {t(biOf(preview.error).vi, biOf(preview.error).en)}
          </Alert></div>
        )}
        {preview.data && !result && (
          <p className="mt-4 text-sm text-muted">
            {t("Liên kết còn hạn đến", "This link expires on")}{" "}
            <strong className="font-semibold">{dateTime(preview.data.expiresAt)}</strong>,
            {preview.data.vcCount != null ? t(`chứa ${preview.data.vcCount} văn bằng. `, ` credentials inside: ${preview.data.vcCount}. `) : " "}{t("Bấm Xác minh để kiểm đầy đủ.", "Press Verify for the full check.")}
          </p>
        )}
      </section>

      {err && <Alert tone="bad" title={t("Xác minh thất bại", "Verification could not be completed")}>{t(err.vi, err.en)}</Alert>}
      {run.isPending && <Spinner label={t("Đang đối chiếu với sổ đăng ký trên chuỗi…", "Checking against the registry on the blockchain…")} />}

      <div aria-live="polite" className="space-y-6">
        {result && <ClientResult result={result} verdictRef={verdictRef} />}
        {result?.server && (
          <details className="sheet p-5">
            <summary className="cursor-pointer font-semibold">{t("Báo cáo của máy chủ (tham khảo)", "Server report (for reference)")}</summary>
            <div className="mt-4">
              <Report report={result.server} verdictRef={serverVerdictRef} />
            </div>
          </details>
        )}
      </div>
      </div>
    </div>
  );
}

function Report({ report, verdictRef }: { report: VerificationReport; verdictRef: React.RefObject<HTMLHeadingElement> }) {
  const { t, lang, dateTime } = useT();
  const checkLabel = (name: string) => t(CHECK_LABEL[name] ?? name, CHECK_LABEL_EN[name] ?? name);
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
                  {ok ? (n > 1 ? t(`${n} văn bằng đều thật`, `All ${n} credentials are genuine`) : t("Văn bằng thật", "Genuine credential")) : t("Không xác minh được", "Verification failed")}
                </h2>
                {ok ? (
                  <p className="mt-2 text-lg text-ink-2 max-w-[52ch]">
                    {t("Còn hiệu lực. Đã đối chiếu với sổ đăng ký trên chuỗi lúc", "Valid. Checked against the registry on the blockchain at")} {dateTime(report.verifiedAt)}.
                  </p>
                ) : (
                  <p className="mt-2 text-lg text-ink-2 max-w-[52ch]">
                    {failed
                      ? t(<>Bước {failIdx + 1} không đạt: {checkLabel(failed.name)}. {failed.detail}</>, <>Step {failIdx + 1} failed: {checkLabel(failed.name)}.</>)
                      : t("Có bước kiểm không đạt.", "A step failed.")}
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
                      {(flagged || c.advisory) && c.detail && lang === "vi" && (
                        <p className="mt-0.5 text-sm text-muted break-words">{c.detail}</p>
                      )}
                      {c.advisory && !c.passed && (
                        <p className="text-sm text-muted">{t("Không ảnh hưởng kết quả xác minh.", "Does not affect the result.")}</p>
                      )}
                    </div>
                    {c.passed ? (
                      <Badge tone="ok">{t("Đạt", "Passed")}</Badge>
                    ) : c.advisory ? (
                      <Badge tone="warn">{t("Cần lưu ý", "Attention")}</Badge>
                    ) : (
                      <Badge tone="bad">{t("Không đạt", "Failed")}</Badge>
                    )}
                  </li>
                );
              })}
            </ol>
          </div>

          <div className="relative lg:self-start">
            <div className="max-w-full">
              <Rosette seed={seed} size={220} animate={animate} title={t("Hoa văn đối chiếu của văn bằng", "Matching pattern of the credential")} />
            </div>
            <p className="mt-4 text-sm text-muted">
              {t("Người học mở văn bằng này trong ví sẽ thấy đúng hoa văn này.", "The holder sees this same pattern when opening the credential in their wallet.")}
            </p>
            {ok && (
              <div className="absolute top-0 right-4 lg:-top-4 lg:-right-4">
                <Seal size={130} animate={animate} />
              </div>
            )}
          </div>
        </div>
      </section>

      <Section title={t("Văn bằng trong bản trình bày", "Credentials in this presentation")}>
        {n ? (
          <ul className="border-t border-rule">
            {report.credentials.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((c) => (
              <li key={c.vcId} className="flex items-start gap-4 border-b border-rule py-4 last:border-b-0">
                <Rosette seed={c.vcId} size={56} />
                <div className="min-w-0 flex-1">
                  <h3 className="text-base font-semibold">{t(c.typeLabel, typeLabelEn(c.typeLabel))}</h3>
                  <p className="mt-1 text-sm text-muted">{t("Cấp bởi", "Issued by")} <Mono value={c.issuerDid} /></p>
                  {statusListUrl(c.issuerDid) && (
                    <p className="mt-1 text-sm">
                      <a className="link" href={statusListUrl(c.issuerDid)!} target="_blank" rel="noreferrer">
                        {t("Danh sách trạng thái (W3C)", "Status list (W3C)")}
                      </a>
                    </p>
                  )}
                  {c.status === "unknown" && (
                    <p className="mt-1 text-sm text-muted">{t("Không đọc được trạng thái trên chuỗi lúc này.", "The status could not be read from the blockchain right now.")}</p>
                  )}
                  {c.replacedBy && (
                    <p className="mt-2 rounded-ctrl bg-warning-soft text-ink p-2 text-sm">
                      {t("Văn bằng này đã được cấp lại. Bản mới:", "This credential was reissued. New version:")} <Mono value={c.replacedBy} />
                    </p>
                  )}
                </div>
                <StatusBadge status={c.status} />
              </li>
            ))}
          </ul>
        ) : <Empty title={t("Bản trình bày không chứa văn bằng nào", "The presentation contains no credentials")} />}
        <Pager page={page} pages={pages} hasNext={page < pages - 1} onPage={setPage} />
        <dl className="space-y-3 mt-4">
          <Row label={t("Người trình bày", "Presenter")}><Mono value={report.holderDid} /></Row>
          <Row label={t("Mã bản trình bày", "Presentation ID")}><Mono value={report.vpId} /></Row>
        </dl>
      </Section>
    </div>
  );
}
