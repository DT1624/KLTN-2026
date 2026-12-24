/**
 * XÁC MINH HÀNG LOẠT: nhiều liên kết chia sẻ một lượt, dùng chung bộ xác minh của trang đơn (`verifyMany`).
 *
 * Từ mỗi liên kết chỉ rút mã và khoá rồi gọi API của chính hệ thống: không bao giờ tải địa chỉ người dùng dán vào.
 * Khoá `#k=` chỉ ở trong bộ nhớ, không vào kết quả xuất. Thuần: mạng và đồng hồ do bên gọi đưa vào, chạy được dưới tsx.
 */
import { csvCell, headerKey } from "./csvImport";
import { decryptShare, type ShareBlob } from "./vcCrypto";
import { maskLabel } from "./constants";
import { subjectName } from "./vcDisplay";
import { cardOf } from "./verifyView";
import {
  verifyMany, type ChainViews, type ClientCheck, type ClientReport, type SharePayload, type VcStatus, type verifyPayload,
} from "./verify";
import { checkDetailEn, STATUS_EN, typeLabelEn } from "./verifyEn";

/** Số liên kết tối đa một lượt. */
export const BULK_MAX = 200;
/** Số liên kết xử lý cùng lúc. */
export const BULK_WAVE = 4;
/** Trần lượt đọc kho chia sẻ mỗi phút: dưới hạn mức 300/phút/IP của dịch vụ, chừa chỗ cho phần còn lại của trang. */
export const BULK_READS_PER_MIN = 150;
const READ_GAP_MS = 60_000 / BULK_READS_PER_MIN;
const BUSY_TRIES = 4;
const BUSY_WAIT_S = 15;
const BUSY_WAIT_MAX_S = 60;

export interface BulkLink {
  /** Thứ tự trong danh sách đã gộp trùng (từ 1). */
  n: number;
  /** "" = dòng không phải liên kết chia sẻ. */
  token: string;
  key: string | null;
}

const LINK_RE = /^(?:https?:\/\/[^\s/?#]+)?(?:\/[^\s?#]*)?\/verify\/([A-Za-z0-9_-]{8,128})\/?(?:\?[^\s#]*)?(?:#k=([A-Za-z0-9_-]+))?$/;
const BARE_RE = /^([A-Za-z0-9_-]{8,128})#k=([A-Za-z0-9_-]+)$/;

/** Liên kết chia sẻ (…/verify/<mã>#k=<khoá>) hoặc dạng trơn <mã>#k=<khoá> của máy quét QR; khác ⇒ null. */
export function parseBulkLink(s: string): { token: string; key: string | null } | null {
  const t = s.trim();
  const m = t.match(LINK_RE) ?? t.match(BARE_RE);
  return m ? { token: m[1]!, key: m[2] ?? null } : null;
}

/** Bỏ dòng trống, gộp liên kết trùng; dòng sai dạng vẫn giữ để người dùng thấy. Quá trần ⇒ `over` (không chạy một phần). */
export function collectLinks(lines: readonly string[]): { links: BulkLink[]; duplicates: number; over: boolean } {
  const links: BulkLink[] = [];
  const seen = new Set<string>();
  let duplicates = 0;
  for (const raw of lines) {
    const s = raw.trim();
    if (s === "") continue;
    const p = parseBulkLink(s);
    const id = p ? `${p.token}#${p.key ?? ""}` : `?${s}`;
    if (seen.has(id)) { duplicates++; continue; }
    seen.add(id);
    links.push({ n: links.length + 1, token: p?.token ?? "", key: p?.key ?? null });
  }
  return { links, duplicates, over: links.length > BULK_MAX };
}

const LINK_HEADERS = ["lienket", "lienketchiase", "link", "url"];

/** Cột liên kết của tệp: theo tiêu đề "liên kết"/"link"/"url", không có thì cột đầu tiên trông giống liên kết. null = không thấy. */
export function linksFromRecords(records: readonly { cells: string[] }[]): string[] | null {
  const header = records[0]?.cells.findIndex((c) => LINK_HEADERS.includes(headerKey(c))) ?? -1;
  if (header >= 0) return records.slice(1).map((r) => r.cells[header] ?? "");
  const width = Math.max(0, ...records.map((r) => r.cells.length));
  for (let col = 0; col < width; col++) {
    const first = records.findIndex((r) => parseBulkLink(r.cells[col] ?? "") !== null);
    // Dòng đứng trước liên kết đầu tiên là tiêu đề lạ, không tính là liên kết hỏng.
    if (first >= 0) return records.slice(first).map((r) => r.cells[col] ?? "");
  }
  return null;
}

export type BulkGroup = "passed" | "failed" | "unchecked";

/** Lý do "chưa kiểm được" (và không đạt ở mức liên kết). `permanent` = kiểm lại cũng vậy. */
export const BULK_REASONS = {
  "invalid-link": { permanent: true, vi: "Không phải liên kết chia sẻ của hệ thống", en: "Not a share link of this system" },
  "no-key": { permanent: true, vi: "Liên kết thiếu khoá giải mã (#k=…)", en: "The link has no decryption key (#k=…)" },
  gone: { permanent: true, vi: "Liên kết đã hết hạn hoặc đã bị người giữ thu hồi", en: "The link has expired or was withdrawn by the holder" },
  "not-found": { permanent: true, vi: "Liên kết không tồn tại", en: "This link does not exist" },
  decrypt: { permanent: true, vi: "Không giải mã được: khoá sai hoặc bản mã đã bị sửa", en: "Could not decrypt: wrong key or altered data" },
  legacy: { permanent: true, vi: "Liên kết bản cũ: trình duyệt không tự kiểm được, hãy mở ở thẻ Một liên kết", en: "Old-format link: your browser cannot check it; open it in the Single link tab" },
  busy: { permanent: false, vi: "Máy chủ đang giới hạn lượt đọc (429), hãy kiểm lại sau", en: "The server is limiting requests (429); check again later" },
  server: { permanent: false, vi: "Không lấy được bản trình bày từ máy chủ", en: "Could not fetch the presentation from the server" },
  chain: { permanent: false, vi: "Chuỗi bận hoặc chưa trả lời đầy đủ", en: "The blockchain is busy or did not fully answer" },
  diverged: { permanent: false, vi: "Hai nguồn dữ liệu chuỗi lệch nhau", en: "The two blockchain sources disagree" },
  error: { permanent: false, vi: "Không kiểm được bản trình bày", en: "The presentation could not be checked" },
  stopped: { permanent: false, vi: "Đã dừng trước khi kiểm", en: "Stopped before it was checked" },
} as const;
export type BulkReason = keyof typeof BULK_REASONS;

/** Một dòng kết quả: mỗi văn bằng một dòng; liên kết không tới được bước kiểm thì một dòng duy nhất. */
export interface BulkRow {
  n: number;
  group: BulkGroup;
  reason?: BulkReason;
  vcId?: string;
  status?: VcStatus;
  /** Chỉ có khi nội dung đã xác thực. */
  holder?: string;
  issuer?: string;
  title?: string;
  vcType?: number;
  /** Phép tham khảo cần lưu ý (dành cho bên khác, mã đã dùng, chỉ một nguồn…). */
  notes?: ClientCheck[];
}

const unchecked = (n: number, reason: BulkReason): BulkRow => ({ n, group: "unchecked", reason });

/** Các dòng của một báo cáo. Chỉ "đạt" khi trạng thái văn bằng hợp lệ VÀ cả bản trình bày đạt. */
export function rowsOfReport(n: number, report: ClientReport, vp: Record<string, unknown>): BulkRow[] {
  const vcs: unknown[] = Array.isArray(vp.verifiableCredential) ? vp.verifiableCredential : [];
  const vcById = new Map(vcs.map((v, i) => {
    const vc = typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {};
    return [typeof vc.id === "string" ? vc.id : `#${i + 1}`, vc] as const;
  }));
  const diverged = report.checks.some((c) => c.id === "chain-sources" && c.passed === null);
  const groupOf = (s: VcStatus): BulkGroup => (s.state === "valid" ? "passed" : s.state === "unknown" ? "unchecked" : "failed");
  const rows = Object.entries(report.statusByVcId).map(([vcId, status]): BulkRow => {
    const vc = vcById.get(vcId) ?? {};
    const card = cardOf(report, vc, vcId);
    const authentic = report.authenticByVcId[vcId] === true;
    const group = groupOf(status);
    const notes = report.checks.filter((c) => (c.vcId === vcId || c.vcId === undefined)
      && c.advisory && (c.passed !== true || c.code === "single-source"));
    return {
      n, vcId, status, group, notes,
      ...(group === "unchecked" ? { reason: diverged ? "diverged" as const : "chain" as const } : {}),
      title: card.title, ...(report.vcTypeByVcId[vcId] !== undefined ? { vcType: report.vcTypeByVcId[vcId] } : {}),
      ...(authentic ? { holder: subjectName(vc) } : {}),
      ...(card.issuerLine?.kind === "verified" ? { issuer: card.issuerLine.name ?? card.issuerLine.issuer } : {}),
    };
  });
  // Không có văn bằng nào, hoặc bản trình bày không đạt mà không dòng nào phản ánh: không được để lọt thành "đạt".
  if (rows.length === 0 || (report.overallValid !== true && rows.every((r) => r.group === "passed"))) {
    rows.push(report.overallValid === false ? { n, group: "failed" } : unchecked(n, "error"));
  }
  return rows;
}

export interface BulkDeps {
  /** GET /verify/share/{token}, ẩn danh; lỗi mang `status` và `retryAfter` (ApiError). */
  fetchShare: (token: string) => Promise<{ blob?: ShareBlob }>;
  views: ChainViews;
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  now?: () => number;
}

/** Giữ qua các lượt của một danh sách: bản mã đã tải (kiểm lại không đọc kho nữa) và mốc được đọc tiếp. */
export interface BulkCache { blobs: Map<string, ShareBlob>; nextReadAt: number }
export const newBulkCache = (): BulkCache => ({ blobs: new Map(), nextReadAt: 0 });

const abortableSleep = (ms: number, signal: AbortSignal) => new Promise<void>((ok) => {
  if (signal.aborted) { ok(); return; }
  const done = () => { clearTimeout(timer); signal.removeEventListener("abort", done); ok(); };
  const timer = setTimeout(done, ms);
  signal.addEventListener("abort", done);
});

export interface BulkOptions {
  deps: BulkDeps;
  cache: BulkCache;
  signal: AbortSignal;
  ctx?: Parameters<typeof verifyPayload>[3];
  onRows: (n: number, rows: BulkRow[]) => void;
  /** Số giây đang chờ vì 429; 0 = hết chờ. */
  onWaiting?: (seconds: number) => void;
  /** Mã dùng một lần của bản trình bày đã kiểm xong (để bên gọi ghi "đã thấy"). */
  onChallenge?: (challenge: string) => void;
}

type Loaded = { link: BulkLink; payload: SharePayload };

/** Tải và giải mã một liên kết; không tới được bước kiểm thì giao dòng lý do và trả null. */
async function load(link: BulkLink, o: BulkOptions): Promise<Loaded | null> {
  const { deps, cache, signal } = o;
  const now = deps.now ?? Date.now;
  const sleep = deps.sleep ?? abortableSleep;
  const give = (reason: BulkReason) => { o.onRows(link.n, [unchecked(link.n, reason)]); return null; };
  if (link.token === "") return give("invalid-link");
  if (!link.key) return give("no-key");
  let blob = cache.blobs.get(link.token);
  for (let attempt = 1; !blob; attempt++) {
    // Giữ chỗ trước khi chờ để các liên kết cùng đợt không đọc dồn một lúc.
    const at = Math.max(now(), cache.nextReadAt);
    cache.nextReadAt = at + READ_GAP_MS;
    if (at > now()) await sleep(at - now(), signal);
    if (signal.aborted) return null;
    try {
      const share = await deps.fetchShare(link.token);
      if (!share.blob) return give("legacy");
      blob = share.blob;
      cache.blobs.set(link.token, blob);
    } catch (e) {
      const { status, retryAfter } = (e ?? {}) as { status?: unknown; retryAfter?: unknown };
      if (status === 410) return give("gone");
      if (status === 404) return give("not-found");
      if (status === 400) return give("invalid-link");
      if (status !== 429) return give("server");
      if (attempt >= BUSY_TRIES) return give("busy");
      const wait = Math.min(typeof retryAfter === "number" && retryAfter > 0 ? retryAfter : BUSY_WAIT_S, BUSY_WAIT_MAX_S);
      cache.nextReadAt = Math.max(cache.nextReadAt, now() + wait * 1000);
      o.onWaiting?.(wait);
      await sleep(wait * 1000, signal);
      o.onWaiting?.(0);
      if (signal.aborted) return null;
    }
  }
  let p: Record<string, unknown>;
  try {
    p = await decryptShare(blob, link.key);
  } catch {
    return give("decrypt");
  }
  if (p.v !== 2 || typeof p.vp !== "object" || p.vp === null || !Array.isArray(p.evidence)) return give("legacy");
  return { link, payload: p as unknown as SharePayload };
}

/** Chạy theo đợt; một liên kết hỏng không ảnh hưởng liên kết khác. Dừng giữa chừng thì phần chưa kiểm ghi "đã dừng". */
export async function runBulk(links: readonly BulkLink[], o: BulkOptions): Promise<void> {
  const done = new Set<number>();
  const emit = (n: number, rows: BulkRow[]) => { done.add(n); o.onRows(n, rows); };
  const opts: BulkOptions = { ...o, onRows: emit };
  for (let i = 0; i < links.length && !o.signal.aborted; i += BULK_WAVE) {
    const loaded = (await Promise.all(links.slice(i, i + BULK_WAVE).map((l) =>
      load(l, opts).catch(() => { emit(l.n, [unchecked(l.n, "error")]); return null; }))))
      .filter((x): x is Loaded => x !== null);
    if (o.signal.aborted) break;
    const byId = new Map(loaded.map((x) => [String(x.link.n), x]));
    await verifyMany(
      loaded.map((x) => ({ id: String(x.link.n), payload: x.payload })), o.deps.views, (o.deps.now ?? Date.now)(),
      (id, report) => {
        const x = byId.get(id)!;
        const vp = x.payload.vp;
        emit(x.link.n, rowsOfReport(x.link.n, report, vp));
        const ch = (vp.proof as { challenge?: unknown } | undefined)?.challenge;
        if (typeof ch === "string" && ch !== "") o.onChallenge?.(ch);
      },
      (id) => { const x = byId.get(id)!; emit(x.link.n, [unchecked(x.link.n, "error")]); },
      o.ctx,
    );
  }
  for (const l of links) if (!done.has(l.n)) o.onRows(l.n, [unchecked(l.n, "stopped")]);
}

/** Liên kết cần chạy lại: có dòng "chưa kiểm được" mà lý do không phải vĩnh viễn. */
export function toRecheck(links: readonly BulkLink[], results: ReadonlyMap<number, BulkRow[]>): BulkLink[] {
  return links.filter((l) => results.get(l.n)?.some((r) => r.group === "unchecked" && r.reason !== undefined && !BULK_REASONS[r.reason].permanent));
}

export const BULK_GROUPS: Record<BulkGroup, { vi: string; en: string }> = {
  passed: { vi: "Đạt", en: "Passed" }, failed: { vi: "Không đạt", en: "Failed" }, unchecked: { vi: "Chưa kiểm được", en: "Not checked" },
};

/** Câu giải thích của một dòng: lý do, hoặc trạng thái kèm phép quyết định. */
export function rowDetail(r: BulkRow, lang: "vi" | "en"): string {
  if (r.reason) return BULK_REASONS[r.reason][lang];
  if (!r.status || r.group === "passed") return "";
  if (lang === "vi") return r.status.reason;
  return r.status.check ? checkDetailEn(r.status.check) : "";
}
export const rowStatus = (r: BulkRow, lang: "vi" | "en"): string =>
  !r.status ? BULK_GROUPS[r.group][lang] : lang === "vi" ? r.status.label : STATUS_EN[r.status.label] ?? r.status.label;
export const rowTitle = (r: BulkRow, lang: "vi" | "en"): string =>
  lang === "vi" || r.title === undefined ? r.title ?? ""
    : r.vcType === undefined ? "Credential (type not confirmed on chain)" : typeLabelEn(maskLabel(r.vcType));
export const rowNotes = (r: BulkRow, lang: "vi" | "en"): string =>
  (r.notes ?? []).map((c) => (lang === "vi" ? c.detail : checkDetailEn(c))).join(" ");

/** Tệp kết quả (CSV, có BOM). Liên kết ghi KHÔNG kèm khoá `#k=`; dòng sai dạng không chép lại nội dung người dùng dán. */
export function bulkCsv(links: readonly BulkLink[], results: ReadonlyMap<number, BulkRow[]>, lang: "vi" | "en"): string {
  const head = lang === "vi"
    ? ["STT", "Liên kết (không kèm khoá)", "Kết quả", "Trạng thái", "Lý do", "Họ tên", "Văn bằng", "Đơn vị cấp", "Mã văn bằng", "Lưu ý"]
    : ["No.", "Link (without key)", "Result", "Status", "Reason", "Full name", "Credential", "Issuer", "Credential ID", "Notes"];
  const rows = links.flatMap((l) => (results.get(l.n) ?? []).map((r) => [
    String(l.n), l.token === "" ? "" : `/verify/${l.token}`, BULK_GROUPS[r.group][lang], rowStatus(r, lang), rowDetail(r, lang),
    r.holder ?? "", rowTitle(r, lang), r.issuer ?? "", r.vcId ?? "", rowNotes(r, lang),
  ]));
  return "\ufeff" + [head, ...rows].map((r) => r.map((c) => csvCell(c)).join(",")).join("\r\n") + "\r\n";
}
