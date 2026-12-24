/**
 * Tiết lộ chọn lọc từng thuộc tính của văn bằng.
 *
 * `credentialSubject = {id, "vnu:sd": {alg, digests}}`: mỗi thuộc tính là một mục `[muối, tên, giá trị]`, văn bằng chỉ
 * mang giá trị băm SHA3-256(nhãn ‖ 0x00 ‖ JCS(mục)). Các mục đi kèm ở khoá `vnu:disclosures` cấp cao nhất, NGOÀI phần
 * băm và ký, nên người học bỏ bớt mục mà gốc Merkle và chữ ký đơn vị cấp vẫn khớp.
 *
 * Bất biến dùng chung với Go (internal/disclosure), vector: tests/fixtures/selective-disclosure-vectors.json.
 * Văn bằng cũ (không có `vnu:sd`) đi qua mọi hàm ở đây không đổi. Thuần, chạy được dưới tsx.
 */
import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import { jcs, stripProof } from "./dataIntegrity";

export const SD_KEY = "vnu:sd";
export const DISCLOSURES_KEY = "vnu:disclosures";
/** Giá trị mở cam kết (bí mật của người học): cấp cao nhất của bản rõ, ngoài phần băm và ký, KHÔNG BAO GIỜ gửi đi. */
export const OPENINGS_KEY = "vnu:openings";
export const SD_ALG = "sha3-256";
const SD_LABEL = "vnu-trust/sd/v1";
/** Số thuộc tính tối đa của một văn bằng. */
export const MAX_ATTRIBUTES = 64;

/** Một mục thuộc tính: [muối 16 byte base64url, tên, giá trị]. */
export type Disclosure = [salt: string, name: string, value: unknown];

const SALT_RE = /^[A-Za-z0-9_-]{22}$/;
/** Chỉ tên `vnu:…`: chặn `id`, `type`, `@context`, `__proto__` và mọi khoá có nghĩa riêng. */
const NAME_RE = /^vnu:[A-Za-z][A-Za-z0-9]{0,63}$/;
const DIGEST_RE = /^0x[0-9a-f]{64}$/;

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const subjectOf = (vc: Record<string, unknown>): Record<string, unknown> => (isObj(vc.credentialSubject) ? vc.credentialSubject : {});

/** Bỏ giá trị mở cam kết; văn bằng không có thì trả đúng đối tượng cũ. */
export function stripOpenings(vc: Record<string, unknown>): Record<string, unknown> {
  if (!Object.hasOwn(vc, OPENINGS_KEY)) return vc;
  const { [OPENINGS_KEY]: _o, ...rest } = vc;
  return rest;
}

/** Văn bằng không kèm các mục thuộc tính và giá trị mở, GIỮ `proof`: đúng tài liệu mà đơn vị cấp đã ký. */
export function stripDisclosures(vc: Record<string, unknown>): Record<string, unknown> {
  const { [DISCLOSURES_KEY]: _d, [OPENINGS_KEY]: _o, ...rest } = vc;
  return rest;
}

/** Nội dung để băm (lá Merkle) và ký: văn bằng bỏ `proof` và bỏ `vnu:disclosures`. */
export const credentialContent = (vc: Record<string, unknown>): Record<string, unknown> => stripProof(stripDisclosures(vc));

export const isSelective = (vc: Record<string, unknown>): boolean => Object.hasOwn(subjectOf(vc), SD_KEY);

export function disclosureDigest(d: Disclosure): string {
  return "0x" + bytesToHex(sha3_256(utf8ToBytes(`${SD_LABEL}\u0000${jcs(d)}`)));
}

/** Tên dùng được và giá trị khác null/undefined: điều kiện hình dạng của một mục. */
const wellFormed = (d: unknown): d is Disclosure =>
  Array.isArray(d) && d.length === 3 && typeof d[0] === "string" && SALT_RE.test(d[0])
  && typeof d[1] === "string" && NAME_RE.test(d[1]) && d[1] !== SD_KEY && d[1] !== DISCLOSURES_KEY
  && d[2] !== null && d[2] !== undefined;

/** Nửa cặp surrogate đứng lẻ (cờ u: cặp đủ đọc thành một ký tự nên không khớp). Go đổi nó thành U+FFFD nên băm hai bên lệch nhau. */
const LONE_RE = /\p{Surrogate}/u;
/** Mọi chuỗi trong giá trị, kể cả khoá lồng nhau, đều là Unicode hợp lệ. */
const textOk = (x: unknown): boolean =>
  typeof x === "string" ? !LONE_RE.test(x) : typeof x !== "object" || x === null || Object.entries(x).flat().every(textOk);

/**
 * Dựng phần chủ thể của văn bằng mới. `digests` xếp tăng dần nên không lộ thứ tự thuộc tính.
 * `newSalt` sinh muối 16 byte base64url, mỗi mục một muối.
 */
export function concealSubject(
  id: string, attributes: Record<string, unknown>, newSalt: () => string,
): { credentialSubject: Record<string, unknown>; disclosures: Disclosure[] } {
  const disclosures = Object.entries(attributes).map(([name, value]): Disclosure => [newSalt(), name, value]);
  if (disclosures.length > MAX_ATTRIBUTES) throw new Error(`Một văn bằng có tối đa ${MAX_ATTRIBUTES} thuộc tính`);
  if (!disclosures.every(wellFormed)) throw new Error("Thuộc tính văn bằng sai tên hoặc sai giá trị");
  const broken = disclosures.find((d) => !textOk(d[2]));
  if (broken) throw new Error(`Thuộc tính ${broken[1]} có ký tự hỏng (thường do biểu tượng bị cắt đôi khi sao chép). Hãy gõ lại rồi cấp.`);
  return {
    credentialSubject: { id, [SD_KEY]: { alg: SD_ALG, digests: disclosures.map(disclosureDigest).sort() } },
    disclosures,
  };
}

export interface DisclosureCheck {
  /** Văn bằng có dùng dạng tiết lộ chọn lọc không. */
  selective: boolean;
  disclosed: number;
  /** Số thuộc tính không được tiết lộ; 0 khi có lỗi. */
  hidden: number;
  /** Lý do không đạt đầu tiên (không chứa tên hay giá trị thuộc tính), null nếu đạt. */
  problem: string | null;
}

/** Kiểm các mục thuộc tính với danh sách băm đã ký. Câu lỗi phải trùng Check của gói Go internal/disclosure. */
export function checkDisclosures(vc: Record<string, unknown>): DisclosureCheck {
  const selective = isSelective(vc);
  const bad = (problem: string): DisclosureCheck => ({ selective, disclosed: 0, hidden: 0, problem });
  const has = Object.hasOwn(vc, DISCLOSURES_KEY);
  if (!selective) {
    return has ? bad("Có mục thuộc tính kèm theo nhưng văn bằng không dùng dạng tiết lộ chọn lọc.")
      : { selective, disclosed: 0, hidden: 0, problem: null };
  }
  const subj = subjectOf(vc);
  const sd = subj[SD_KEY];
  if (!isObj(sd) || Object.keys(sd).length !== 2 || sd.alg !== SD_ALG || !Array.isArray(sd.digests)) return bad("Khối băm thuộc tính sai cấu trúc.");
  const digests = sd.digests as unknown[];
  if (digests.length > MAX_ATTRIBUTES) return bad("Văn bằng có quá nhiều thuộc tính.");
  // Tăng dần nghiêm ngặt: không trùng băm và không lộ thứ tự thuộc tính.
  if (!digests.every((x, i) => typeof x === "string" && DIGEST_RE.test(x) && (i === 0 || (digests[i - 1] as string) < x))) {
    return bad("Danh sách băm thuộc tính sai dạng hoặc không được sắp xếp.");
  }
  const items = has ? vc[DISCLOSURES_KEY] : [];
  if (!Array.isArray(items)) return bad("Các mục thuộc tính kèm theo sai cấu trúc.");
  if (items.length > digests.length) return bad("Số mục thuộc tính nhiều hơn số băm trong văn bằng.");
  const known = new Set(digests);
  const seen = new Set<string>();
  for (const it of items as unknown[]) {
    if (!wellFormed(it)) return bad("Có mục thuộc tính sai cấu trúc hoặc tên không được phép.");
    if (Object.hasOwn(subj, it[1])) return bad("Có mục thuộc tính đè lên thuộc tính sẵn có của văn bằng.");
    if (seen.has(it[1])) return bad("Có hai mục thuộc tính trùng tên.");
    seen.add(it[1]);
    let digest = "";
    try { digest = disclosureDigest(it); } catch { /* giá trị không biểu diễn được: coi như không khớp */ }
    if (!known.has(digest)) return bad("Có mục thuộc tính không khớp băm đơn vị cấp đã ký.");
  }
  return { selective, disclosed: items.length, hidden: digests.length - items.length, problem: null };
}

/** Các mục đúng hình dạng và không đè thuộc tính sẵn có, mỗi tên lấy mục đầu. */
function usable(vc: Record<string, unknown>): Disclosure[] {
  const items = isSelective(vc) && Array.isArray(vc[DISCLOSURES_KEY]) ? (vc[DISCLOSURES_KEY] as unknown[]) : [];
  const seen = new Set(Object.keys(subjectOf(vc)));
  return items.filter((d): d is Disclosure => wellFormed(d) && !seen.has(d[1]) && (seen.add(d[1]), true));
}

/**
 * Chủ thể để ĐỌC: thuộc tính đã tiết lộ trải phẳng như văn bằng cũ, bỏ khối băm. Mọi nơi hiển thị hay điền lại biểu mẫu
 * dùng hàm này thay cho `credentialSubject`. KHÔNG kiểm băm: chỉ tin khi `checkDisclosures` đã đạt.
 */
export function disclosedSubject(vc: Record<string, unknown>): Record<string, unknown> {
  const { [SD_KEY]: _sd, ...rest } = subjectOf(vc);
  for (const [, name, value] of usable(vc)) rest[name] = value;
  return rest;
}

/** Tên các thuộc tính chọn được; văn bằng cũ trả rỗng (chỉ đưa được cả văn bằng). */
export const attributeNames = (vc: Record<string, unknown>): string[] => usable(vc).map((d) => d[1]);

/** Bản để chia sẻ: chỉ giữ mục có tên trong `names`. Văn bằng cũ trả nguyên vì không bỏ được thuộc tính nào. */
export function selectDisclosures(vc: Record<string, unknown>, names: readonly string[]): Record<string, unknown> {
  if (!isSelective(vc)) return stripOpenings(vc);
  return { ...stripDisclosures(vc), [DISCLOSURES_KEY]: usable(vc).filter((d) => names.includes(d[1])) };
}
