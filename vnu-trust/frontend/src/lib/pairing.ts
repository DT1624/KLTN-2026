/**
 * GHÉP MÃ SINH VIÊN VỚI VÍ: đơn vị cấp phát cho mỗi mã sinh viên một liên kết riêng (trường tự gửi, vd. qua email); sinh viên mở
 * bằng ví, ký xác nhận, đơn vị cấp nhận được cặp {mã sinh viên, địa chỉ ví, DID}. Dịch vụ không biết cặp nào.
 *
 *   liên kết = {v, batch, iss, epk, exp, student, code} + chữ ký Ed25519 của đơn vị cấp → nằm trọn trong phần #, máy chủ không thấy.
 *   mã hộp   = băm của `code` (16 byte ngẫu nhiên): ai không có liên kết thì không nộp được.
 *   trả lời  = {…, address, did, pk, sig}: ví ký lên toàn bộ nội dung liên kết cùng địa chỉ, rồi mã hoá cho khoá `epk` của đợt.
 *
 * Nói đúng mức: chỉ chứng minh "người cầm liên kết sở hữu ví này". Gốc tin cậy là kênh gửi (email trường); liên kết bị chuyển cho
 * người khác thì không chống được. Dịch vụ vẫn thấy số hộp mỗi đợt, giờ nộp và địa chỉ mạng.
 *
 * Thuần: không đụng `import.meta.env`, chạy được dưới tsx.
 */
import { x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex, randomBytes } from "@noble/hashes/utils";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, verifySignature, type UnlockedWallet } from "./wallet";
import { fromB64url, gcm, hexToBytes, openingKeys, toB64url } from "./vcCrypto";
import { addressOfAud, openSealed, sealTo, type VpAnswerBlob } from "./vpRequest";
import { csvCell, parseCsv, headerKey } from "./csvImport";
import type { VaultRow, VaultStore, VaultWallet } from "./vault";

const LINK_LABEL = "vnu-trust/pair-link/v1";
const PAIR_LABEL = "vnu-trust/pair/v1";
const ANSWER_LABEL = "vnu-trust/pair-answer/v1";
const BOX_LABEL = "vnu-trust/pair-box/v1";

export const MAX_PAIR_STUDENTS = 1024;
export const PAIR_DAYS = [7, 14, 30] as const;
export const PAIR_PATH = "/pair";

/** Mã sinh viên: chữ, số, `.` `_` `-`, bắt đầu bằng chữ hoặc số (ô bắt đầu bằng `-`, `=`, `+`, `@` có thể bị Excel chạy như công thức). */
const STUDENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const ID_RE = /^[A-Za-z0-9_-]{22}$/;
const KEY_RE = /^[A-Za-z0-9_-]{43}$/;
const BAD = "Liên kết này không phải liên kết ghép mã sinh viên hợp lệ của VNU-Trust.";
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

export interface PairLink {
  v: 1;
  /** Mã đợt (16 byte ngẫu nhiên, base64url). */
  batch: string;
  /** DID đơn vị cấp. */
  iss: string;
  /** Khoá công khai X25519 của đợt (32 byte, base64url). */
  epk: string;
  /** Hạn, giây Unix. */
  exp: number;
  student: string;
  /** Mã ngẫu nhiên của riêng sinh viên này (16 byte, base64url). */
  code: string;
}
export interface SignedPairLink { link: PairLink; pk: string; sig: string }

export const boxIdOf = (code: string): string => toB64url(sha3_256(enc.encode(`${BOX_LABEL}|${code}`)).slice(0, 16));

// ---------- Danh sách mã sinh viên ----------

export interface StudentList { students: string[]; problems: string[] }

/** Đọc danh sách mã sinh viên từ các bản ghi của tệp: lấy cột "Mã sinh viên"; tệp một cột không tiêu đề thì lấy luôn cột đó. */
export function studentsFromRecords(records: { line: number; cells: string[]; numeric?: readonly number[] }[]): StudentList {
  const names = ["masinhvien", "mssv", "masv", "studentid"];
  if (records.length === 0) return { students: [], problems: ["Danh sách trống"] };
  const col = records[0]!.cells.findIndex((c) => names.includes(headerKey(c)));
  if (col < 0 && records.some((r) => r.cells.filter((c) => c.trim() !== "").length > 1)) {
    return { students: [], problems: ["Không thấy cột \"Mã sinh viên\""] };
  }
  const students: string[] = [], problems: string[] = [];
  const seen = new Map<string, number>();
  for (const r of records.slice(col < 0 ? 0 : 1)) {
    const v = (r.cells[Math.max(col, 0)] ?? "").trim();
    const before = seen.get(v.toLowerCase());
    if (v === "") problems.push(`Dòng ${r.line}: thiếu mã sinh viên`);
    else if (r.numeric?.includes(Math.max(col, 0))) problems.push(`Dòng ${r.line}: mã sinh viên đang là số nên có thể đã mất số 0 ở đầu; hãy đổi cột sang dạng Văn bản`);
    else if (!STUDENT_RE.test(v)) problems.push(`Dòng ${r.line}: mã sinh viên "${v.slice(0, 40)}" có ký tự không được dùng hoặc quá 32 ký tự`);
    else if (before !== undefined) problems.push(`Dòng ${r.line}: mã sinh viên ${v} trùng với dòng ${before}`);
    else { seen.set(v.toLowerCase(), r.line); students.push(v); }
  }
  if (students.length > MAX_PAIR_STUDENTS) problems.push(`Danh sách có ${students.length} mã, quá ${MAX_PAIR_STUDENTS} mã của một đợt; hãy chia nhỏ`);
  return { students, problems };
}
export function studentsFromText(text: string): StudentList {
  const { records, error } = parseCsv(text);
  return error ? { students: [], problems: [error] } : studentsFromRecords(records);
}

// ---------- Liên kết ----------

const signedLink = (l: PairLink) => `${LINK_LABEL}\n${canonicalize(l)}`;

/** `1.batch.epk.exp.iss.student.code.pk.sig`: mọi đoạn an toàn cho URL; mã sinh viên bọc base64url vì có thể chứa dấu chấm. */
export function encodePairLink({ link: l, pk, sig }: SignedPairLink): string {
  return [l.v, l.batch, l.epk, l.exp, l.iss, toB64url(enc.encode(l.student)), l.code, toB64url(hexToBytes(pk)), toB64url(hexToBytes(sig))].join(".");
}
/** Đọc lại liên kết; chỉ kiểm hình dạng, chưa kiểm chữ ký (xem `pairLinkProblem`). */
export function decodePairLink(code: string): SignedPairLink {
  try {
    const p = code.split(".");
    if (p.length !== 9 || p[0] !== "1" || !/^[1-9][0-9]{0,15}$/.test(p[3]!)) throw new Error(BAD);
    const link: PairLink = { v: 1, batch: p[1]!, epk: p[2]!, exp: Number(p[3]), iss: p[4]!, student: dec.decode(fromB64url(p[5]!)), code: p[6]! };
    const pk = fromB64url(p[7]!), sig = fromB64url(p[8]!);
    addressOfAud(link.iss);
    if (!ID_RE.test(link.batch) || !KEY_RE.test(link.epk) || !STUDENT_RE.test(link.student) || !ID_RE.test(link.code) || pk.length !== 32 || sig.length !== 64) throw new Error(BAD);
    return { link, pk: bytesToHex(pk), sig: bytesToHex(sig) };
  } catch {
    throw new Error(BAD);
  }
}
export const buildPairUrl = (origin: string, code: string): string => `${origin}${PAIR_PATH}#p=${code}`;

/**
 * Vì sao KHÔNG nên ghép ví theo liên kết này; null = đúng đơn vị cấp ký và còn hạn. `asker`: tra trên chuỗi (lookupAsker);
 * chỉ khoá HIỆN HÀNH được tính. Không đọc được chuỗi ⇒ "unverified": chưa cho ghép, nhưng không nói là giả.
 */
export interface PairProblem { code: "signature" | "owner" | "unverified" | "expired"; text: string }
export function pairLinkProblem({ link, pk, sig }: SignedPairLink, authKey: string | null | undefined, now: number = Date.now()): PairProblem | null {
  if (!verifySignature(pk, signedLink(link), sig)) return { code: "signature", text: "Chữ ký của liên kết không đúng: nội dung đã bị sửa. Đừng dùng liên kết này." };
  if (!authKey) return { code: "unverified", text: "Không đọc được chuỗi để kiểm đơn vị cấp nên chưa ghép được. Hãy thử lại khi có mạng." };
  if (addressFromPublicKeyHex(pk) !== authKey.toLowerCase()) return { code: "owner", text: "Liên kết không ký bằng khoá hiện hành của đơn vị cấp ghi trong đó. Đừng dùng; hãy xin trường gửi liên kết mới." };
  if (now >= link.exp * 1000) return { code: "expired", text: "Theo đồng hồ của máy này, liên kết đã hết hạn. Nếu dịch vụ từ chối, hãy xin trường gửi liên kết mới." };
  return null;
}

// ---------- Phía sinh viên ----------

interface PairClaim extends PairLink { address: string; did: string }
export interface PairAnswer extends PairClaim { pk: string; sig: string }
const signedClaim = (c: PairClaim) => `${PAIR_LABEL}\n${canonicalize(c)}`;
const answerCtx = (l: PairLink) => `${ANSWER_LABEL}|${sha3_256Hex(l)}`;

/** Ví ký "mã sinh viên này là của ví này" cho đúng liên kết rồi mã hoá cho đơn vị cấp. */
export async function buildPairAnswer(wallet: UnlockedWallet, signed: SignedPairLink, authKey: string | null | undefined): Promise<VpAnswerBlob> {
  const problem = pairLinkProblem(signed, authKey);
  if (problem && problem.code !== "expired") throw new Error(problem.text); // giờ máy có thể lệch: dịch vụ mới là bên quyết (410)
  const claim: PairClaim = { ...signed.link, address: wallet.address.toLowerCase(), did: wallet.did };
  const answer: PairAnswer = { ...claim, pk: wallet.publicKeyHex.replace(/^0x/, ""), sig: signMessage(wallet, signedClaim(claim)).replace(/^0x/, "") };
  if (!verifySignature(answer.pk, signedClaim(claim), answer.sig)) throw new Error("Ví đã khoá khi đang ký. Hãy mở ví rồi thử lại.");
  return sealTo(answer, signed.link.epk, answerCtx(signed.link));
}

// ---------- Phía đơn vị cấp ----------

export interface PairRow {
  student: string; code: string;
  /** wait: chưa trả lời; paired: đã ghép; bad: trả lời hỏng; off: cán bộ đã huỷ liên kết hoặc bỏ ghép. */
  state: "wait" | "paired" | "bad" | "off";
  address?: string; did?: string; at?: number; why?: string;
}
/** Một đợt, lưu mã hoá trên thiết bị. Khoá của đợt dẫn từ `seed` nên đổi khoá ví không làm mất đợt đang chờ. */
export interface PairBatch { v: 1; id: string; seed: string; iss: string; exp: number; createdAt: number; rows: PairRow[]; signer: { pk: string; sigs: string[] } }

export function batchKeys(seed: string): { epkPriv: string; epk: string; readSecret: string } {
  const derive = (what: string) => hkdf(sha256, fromB64url(seed), undefined, `${LINK_LABEL}|${what}`, 32);
  const priv = derive("epk");
  return { epkPriv: toB64url(priv), epk: toB64url(x25519.getPublicKey(priv)), readSecret: "0x" + bytesToHex(derive("read")) };
}
/** `epk` tính một lần cho cả đợt rồi truyền vào: dẫn lại khoá ở từng dòng thì đợt 1024 người mất nhiều giây. */
const linkOf = (b: PairBatch, r: PairRow, epk: string): PairLink => ({ v: 1, batch: b.id, iss: b.iss, epk, exp: b.exp, student: r.student, code: r.code });

/** Mở hộp trên dịch vụ rồi ký từng liên kết. `openBoxes` gọi `POST /issuer/pairings`; máy chủ không nhận mã sinh viên. */
export async function createPairBatch(
  wallet: UnlockedWallet, students: string[], days: number,
  openBoxes: (body: { id: string; readHash: string; days: number; ids: string[] }) => Promise<{ expiresAt: string }>,
): Promise<PairBatch> {
  if (students.length < 1 || students.length > MAX_PAIR_STUDENTS || !students.every((s) => STUDENT_RE.test(s))) throw new Error("Danh sách mã sinh viên không hợp lệ");
  const seed = toB64url(randomBytes(32)), id = toB64url(randomBytes(16));
  const rows: PairRow[] = students.map((student) => ({ student, code: toB64url(randomBytes(16)), state: "wait" }));
  const readHash = "0x" + bytesToHex(sha3_256(hexToBytes(batchKeys(seed).readSecret)));
  // Sắp theo mã hộp: thứ tự gửi lên không lộ thứ tự trong danh sách lớp.
  const box = await openBoxes({ id, readHash, days, ids: rows.map((r) => boxIdOf(r.code)).sort() });
  const b: PairBatch = { v: 1, id, seed, iss: wallet.did, exp: Math.floor(Date.parse(box.expiresAt) / 1000), createdAt: Date.now(), rows, signer: { pk: wallet.publicKeyHex.replace(/^0x/, ""), sigs: [] } };
  const epk = batchKeys(seed).epk;
  b.signer.sigs = rows.map((r) => signMessage(wallet, signedLink(linkOf(b, r, epk))).replace(/^0x/, ""));
  if (!verifySignature(b.signer.pk, signedLink(linkOf(b, rows[0]!, epk)), b.signer.sigs[0]!)) throw new Error("Ví đã khoá khi đang tạo liên kết. Hãy mở ví rồi tạo lại.");
  return b;
}

/** Tệp CSV để trường gửi cho sinh viên: chỉ các liên kết chưa dùng. Có BOM để Excel đọc đúng tiếng Việt. */
export function linksCsv(b: PairBatch, origin: string): string {
  const { epk } = batchKeys(b.seed);
  const until = new Date(b.exp * 1000).toLocaleString("vi-VN");
  const lines = b.rows.flatMap((r, i) => (r.state !== "wait" ? [] : [
    `${csvCell(r.student)},${csvCell(buildPairUrl(origin, encodePairLink({ link: linkOf(b, r, epk), pk: b.signer.pk, sig: b.signer.sigs[i]! })))},"${until}"`]));
  return "\ufeff" + ["Mã sinh viên,Liên kết,Hạn", ...lines].join("\r\n") + "\r\n";
}

/** Khoá xác thực hiện hành của từng ví theo chuỗi; `problem` là câu lý do, `unread` = chuỗi không trả lời. */
export type WalletCheck = (rs: { holderAddress: string; holderDid: string }[]) => Promise<{ problem: string | null; unread?: boolean; authKey?: string | null }[]>;
export interface PairApi {
  read: (batch: string, body: { readSecret: string; after: string }) => Promise<{ items: { id: string; blob: VpAnswerBlob }[]; next: string }>;
  close: (batch: string, body: { readSecret: string; ids: string[] }) => Promise<unknown>;
}

/** Mở và kiểm phần không cần chuỗi của một trả lời; sai thì trả câu lý do. */
async function openPairAnswer(b: PairBatch, r: PairRow, blob: VpAnswerBlob, keys: { epk: string; epkPriv: string }): Promise<{ answer: PairAnswer } | { why: string }> {
  const link = linkOf(b, r, keys.epk);
  let a: PairAnswer;
  try { a = await openSealed(blob, link.epk, keys.epkPriv, answerCtx(link)) as unknown as PairAnswer; } catch { return { why: "Không mở được trả lời (bản mã hỏng hoặc của liên kết khác)" }; }
  const claim: PairClaim = { ...link, address: a.address, did: a.did };
  const wantKeys = [...Object.keys(claim), "pk", "sig"].sort().join();
  if (Object.keys(a).sort().join() !== wantKeys || canonicalize({ ...a, pk: "", sig: "" }) !== canonicalize({ ...claim, pk: "", sig: "" })) return { why: "Trả lời không khớp liên kết đã phát" };
  if (typeof a.address !== "string" || !/^0x[0-9a-f]{64}$/.test(a.address) || typeof a.did !== "string") return { why: "Trả lời có địa chỉ ví không hợp lệ" };
  if (typeof a.pk !== "string" || typeof a.sig !== "string" || !verifySignature(a.pk, signedClaim(claim), a.sig)) return { why: "Chữ ký của ví không đúng" };
  return { answer: a };
}

export interface CollectResult { batch: PairBatch; paired: number; bad: number; unread: number }

/**
 * Lấy trả lời mới: mở, kiểm chữ ký, kiểm ví trên chuỗi (DID đang hoạt động, chữ ký bằng khoá HIỆN HÀNH), LƯU rồi mới đóng hộp.
 * Chuỗi không trả lời thì hộp đó để nguyên trên dịch vụ, lần sau đọc lại. Đứt giữa chừng cũng không mất: hộp chưa đóng đọc lại được.
 */
export async function collectAnswers(batch: PairBatch, api: PairApi, checkWallets: WalletCheck, save: (b: PairBatch) => Promise<void>): Promise<CollectResult> {
  const keys = batchKeys(batch.seed), { readSecret } = keys;
  const rows = batch.rows.map((r) => ({ ...r }));
  const byBox = new Map(rows.map((r) => [boxIdOf(r.code), r]));
  let cur: PairBatch = { ...batch, rows };
  let paired = 0, bad = 0, unread = 0, after = "";
  do {
    const page = await api.read(batch.id, { readSecret, after });
    const close: string[] = [];
    const opened: { box: string; row: PairRow; answer: PairAnswer }[] = [];
    const reject = (row: PairRow, why: string) => { row.state = "bad"; row.why = why; bad++; };
    for (const it of page.items) {
      const row = byBox.get(it.id);
      if (!row || row.state !== "wait") { close.push(it.id); continue; } // đã lưu ở lượt trước nhưng chưa kịp đóng
      const o = await openPairAnswer(batch, row, it.blob, keys);
      if ("why" in o) { reject(row, o.why); close.push(it.id); } else opened.push({ box: it.id, row, answer: o.answer });
    }
    const checks = opened.length ? await checkWallets(opened.map((o) => ({ holderAddress: o.answer.address, holderDid: o.answer.did }))) : [];
    opened.forEach(({ box, row, answer }, i) => {
      const c = checks[i];
      if (!c || c.unread) { unread++; return; }
      if (c.problem !== null) reject(row, c.problem);
      else if (!c.authKey) { unread++; return; }
      else if (addressFromPublicKeyHex(answer.pk) !== c.authKey.toLowerCase()) reject(row, "Trả lời không ký bằng khoá hiện hành của ví (ví đã đổi khoá); hãy gửi liên kết mới");
      else { Object.assign(row, { state: "paired", address: answer.address, did: answer.did, at: Date.now() }); paired++; }
      close.push(box);
    });
    if (close.length) {
      cur = { ...batch, rows: rows.map((r) => ({ ...r })) };
      await save(cur);
      await api.close(batch.id, { readSecret, ids: close });
    }
    after = page.next;
  } while (after !== "");
  return { batch: cur, paired, bad, unread };
}

/** Huỷ liên kết chưa dùng, hoặc bỏ một cặp đã ghép. Trả đợt mới (chưa lưu). */
export const dropRow = (b: PairBatch, code: string): PairBatch => ({ ...b, rows: b.rows.map((r) => (r.code === code ? { ...r, state: "off" } : r)) });

// ---------- Bảng ghép ----------

export interface PairEntry { student: string; address: string; did: string; at: number; batch: string; code: string }
export interface PairTable {
  /** Mã sinh viên (chữ thường) → ví, chỉ các cặp không mâu thuẫn. */
  pairs: Map<string, { address: string; did: string }>;
  entries: PairEntry[];
  /** Cặp mâu thuẫn: một mã sinh viên hai ví, hoặc một ví hai mã sinh viên. KHÔNG tự chọn; cán bộ phải bỏ bớt. */
  conflicts: Set<string>;
}
export function pairTable(batches: PairBatch[]): PairTable {
  const entries: PairEntry[] = batches.flatMap((b) => b.rows.flatMap((r) => (r.state === "paired" && r.address && r.did
    ? [{ student: r.student, address: r.address, did: r.did, at: r.at ?? 0, batch: b.id, code: r.code }] : [])));
  const walletsOf = new Map<string, Set<string>>(), studentsOf = new Map<string, Set<string>>();
  const put = (m: Map<string, Set<string>>, k: string, v: string) => { const s = m.get(k) ?? new Set<string>(); s.add(v); m.set(k, s); };
  for (const e of entries) { put(walletsOf, e.student.toLowerCase(), e.address); put(studentsOf, e.address, e.student.toLowerCase()); }
  const clash = (e: PairEntry) => walletsOf.get(e.student.toLowerCase())!.size > 1 || studentsOf.get(e.address)!.size > 1;
  return {
    entries, conflicts: new Set(entries.filter(clash).map((e) => e.code)),
    pairs: new Map(entries.filter((e) => !clash(e)).map((e) => [e.student.toLowerCase(), { address: e.address, did: e.did }])),
  };
}
export const pairsCsv = (t: PairTable): string => "\ufeff" + ["Mã sinh viên,Địa chỉ ví người nhận,DID người nhận",
  ...t.entries.filter((e) => !t.conflicts.has(e.code)).map((e) => [e.student, e.address, e.did].map((c) => csvCell(c)).join(","))].join("\r\n") + "\r\n";

// ---------- Kho mã hoá trên thiết bị ----------

export const PAIR_DB = "vnu-trust-pairing";
export interface PairStore { list: () => Promise<PairBatch[]>; save: (b: PairBatch) => Promise<void>; remove: (id: string) => Promise<void> }

/** Kho các đợt của một ví: khoá dẫn từ khoá ví; hàng còn niêm phong bằng khoá cũ (đã đổi khoá) được niêm phong lại khi đọc. */
export function openPairStore(wallet: VaultWallet, store: VaultStore): PairStore {
  const addr = wallet.address.toLowerCase();
  const keys = openingKeys(wallet).map((k) => hkdf(sha256, k.privateKey, enc.encode(addr), "vnu-trust/pair-store/v1", 32));
  const idOf = (id: string) => `${addr}:pair:${id}`;
  const save = async (b: PairBatch) => {
    const iv = randomBytes(12);
    await store.put({ id: idOf(b.id), address: addr, iv: toB64url(iv), ct: toB64url(await gcm("encrypt", keys[0]!, iv, enc.encode(JSON.stringify(b)), idOf(b.id))) });
  };
  const open = async (row: VaultRow): Promise<PairBatch | null> => {
    for (const [i, k] of keys.entries()) {
      try {
        const b = JSON.parse(dec.decode(await gcm("decrypt", k, fromB64url(row.iv), fromB64url(row.ct), row.id))) as PairBatch;
        if (idOf(b.id) !== row.id) return null;
        if (i > 0) await save(b);
        return b;
      } catch { /* thử khoá sau */ }
    }
    return null;
  };
  return {
    save,
    list: async () => (await Promise.all((await store.list(addr)).map(open))).filter((b): b is PairBatch => b !== null).sort((a, b) => b.createdAt - a.createdAt),
    remove: (id) => store.delete(idOf(id)),
  };
}
