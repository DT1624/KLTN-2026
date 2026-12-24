/**
 * Đối chiếu câu trả lời với yêu cầu xác minh: đủ loại, đúng loại, đủ thuộc tính. Tách bạch với tính thật của từng văn bằng (verify.ts).
 *
 * Nhiều loại trong `types` = cần ĐỦ mỗi loại ít nhất một văn bằng. Chỉ văn bằng hợp lệ mới được tính là đã nhận, loại lấy từ chuỗi;
 * chuỗi không trả lời thì "chưa kiểm được", không bao giờ là đủ. Thuần, chạy được dưới tsx.
 */
import { maskLabel } from "./constants";
import { attributeNames, checkDisclosures, disclosedSubject, isSelective } from "./selectiveDisclosure";
import { fieldLabel } from "./vcDisplay";
import { statusOf, type ClientReport } from "./verify";
import { ownChecksOf } from "./verifyView";
import { conditionFields, describeCondition, offTypes, type Condition, type VpRequest } from "./vpRequest";
import { CLASSIFICATION_RANKS, formatGpa, GPA_COMMIT, GPA_MARKS, gpaClaimName, gpaTo100, thresholdName } from "./catalog";
import { openingOf, type GpaClaim } from "./gpaProof";

const FIELDS = {
  degree: ["vnu:fullName", "vnu:dateOfBirth", "vnu:studentId", "vnu:majorCode", "vnu:major", "vnu:faculty", "vnu:graduationYear", "vnu:classification"],
  transcript: ["vnu:fullName", "vnu:studentId", "vnu:gpa", "vnu:totalCredits", "vnu:courses"],
  micro: ["vnu:fullName", "vnu:certificateName", "vnu:result"],
};
/** Thuộc tính mà một loại văn bằng (bit) có thể có, khớp buildCredential của vcBuild.ts. */
export const fieldsOfType = (bit: number): string[] => (bit === 8 ? FIELDS.transcript : bit === 16 ? FIELDS.micro : FIELDS.degree);

export type TypeState = "received" | "missing" | "unknown";
/**
 * absent = văn bằng hợp lệ đã nhận không có, hoặc đơn vị cấp để trống, thuộc tính này (khác với người học giấu đi: withheld).
 * unclear = có mục bị giấu nhưng không biết có phải thuộc tính này không.
 */
export type FieldState = "given" | "withheld" | "unclear" | "absent" | "unknown";
export interface RequestMatch {
  /** true = đáp ứng đủ; false = có chỗ thiếu hoặc sai; null = chưa kết luận được vì chuỗi chưa trả lời. */
  state: boolean | null;
  types: { bit: number; state: TypeState }[];
  fields: { name: string; state: FieldState }[];
  /** Từng chỗ thiếu, sai hoặc chưa kiểm được; rỗng khi đủ. */
  problems: string[];
  /** Từng điều kiện giá trị của yêu cầu (rỗng khi không có). */
  conditions: { text: string; state: "met" | "unmet" | "unknown"; why?: string }[];
  /** Yêu cầu không nêu thuộc tính và mọi văn bằng gửi về đều giấu hết: bên hỏi không nhận được nội dung nào. */
  noContent: boolean;
}

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const hasField = (vc: Record<string, unknown>, name: string): boolean => {
  const v = disclosedSubject(vc)[name];
  return v !== undefined && v !== null && v !== "";
};
/** Văn bằng còn mục bị giấu và không đưa mục tên `name`; mục đã đưa mà trống là đơn vị cấp để trống, không phải người học giấu. */
const couldHide = (vc: Record<string, unknown>, name: string): boolean => checkDisclosures(vc).hidden > 0 && !Object.hasOwn(disclosedSubject(vc), name);
/**
 * Văn bằng ghi đủ số thuộc tính của loại, nên mục vắng chắc chắn là bị giấu. Ít hơn (bảng điểm không ghi học phần) thì không biết.
 * Bảng điểm có hai dạng (đếm theo vcBuild): cũ = 4 + học phần (đủ khi 5); GPA đọc được thì thêm 4 mục mốc và 1 cam kết
 * (9 không học phần, 10 có học phần), nên 6..9 là chưa đủ.
 */
const isComplete = (vc: Record<string, unknown>, type: number): boolean => {
  const { disclosed, hidden } = checkDisclosures(vc);
  const n = disclosed + hidden;
  if (type === 8) return n === fieldsOfType(type).length || n >= fieldsOfType(type).length + GPA_MARKS.length + 1;
  return n >= fieldsOfType(type).length;
};
const typeNames = (bits: number[]) => bits.map(maskLabel).join(", ");
const fieldNames = (names: string[]) => names.map(fieldLabel).join(", ");

/** Thuộc tính phải được đưa: do bên hỏi nêu, cộng thuộc tính mà các điều kiện cần lộ để kiểm. */
export const requiredFields = (req: Pick<VpRequest, "fields" | "conditions">): string[] =>
  [...new Set([...(req.fields ?? []), ...conditionFields(req.conditions)])];

/** Thuộc tính phải nhận được đúng giá trị. Xếp loại, GPA chỉ do điều kiện cần thì không tính ở đây: mục khẳng định hay bằng chứng cũng đủ, điều kiện tự báo đạt hay không. */
export const exactFields = (req: Pick<VpRequest, "fields" | "conditions">): string[] =>
  requiredFields(req).filter((f) => (f !== "vnu:classification" && f !== "vnu:gpa") || req.fields?.includes(f));

/**
 * Tên các mục mà yêu cầu này cần ở MỘT văn bằng (có thể gồm mục văn bằng không có). Điều kiện xếp loại dùng mục khẳng định đúng bậc nếu
 * văn bằng có; văn bằng cấp trước khi có mục này thì phải lộ xếp loại thật. Điều kiện GPA: mục khẳng định đúng mốc, không có thì cam kết
 * (ví còn giá trị mở để lập bằng chứng), không nữa thì phải lộ điểm.
 */
export function askedNames(vc: Record<string, unknown>, req: Pick<VpRequest, "fields" | "conditions">): string[] {
  const names = attributeNames(vc), exact = exactFields(req);
  const forRank = exact.includes("vnu:classification") ? [] : (req.conditions ?? []).flatMap((c) => {
    if (c.field !== "classification") return [];
    const need = CLASSIFICATION_RANKS.find((r) => r.value === c.value);
    return [need && names.includes(thresholdName(need.rank)) ? thresholdName(need.rank) : "vnu:classification"];
  });
  const forGpa = exact.includes("vnu:gpa") ? [] : (req.conditions ?? []).flatMap((c) => {
    if (c.field !== "gpa") return [];
    const mark = gpaClaimName(c.value);
    return [names.includes(mark) ? mark : names.includes(GPA_COMMIT) && openingOf(vc) ? GPA_COMMIT : "vnu:gpa"];
  });
  return [...new Set([...exact, ...forRank, ...forGpa])];
}

/** Ví đáp một mốc GPA bằng gì, với văn bằng đầy đủ và các mục sẽ gửi: lộ điểm, mục ký sẵn, bằng chứng, không đạt nên không chứng minh được, hay không có gì. */
export type GpaWay = "value" | "claim" | "proof" | "below" | "none";
export function gpaWay(vc: Record<string, unknown>, names: readonly string[], t: number): GpaWay {
  const sent = attributeNames(vc).filter((n) => names.includes(n));
  if (sent.includes("vnu:gpa")) return "value";
  if (sent.includes(gpaClaimName(t))) return "claim";
  const open = sent.includes(GPA_COMMIT) ? openingOf(vc) : null;
  return open ? (open.g >= t ? "proof" : "below") : "none";
}

/** Văn bằng dạng cũ (phẳng) không bỏ được thuộc tính nào nên gửi là lộ điểm, dù `gpaWay` trả "none" vì không có mục để chọn. */
export const sendsFlatGpa = (vc: Record<string, unknown>): boolean => !isSelective(vc) && hasField(vc, "vnu:gpa");

/** Phía người học, trước khi gửi: các mốc ví sẽ chứng minh được bằng bằng chứng (chưa lập, chỉ để tự đối chiếu). */
export const localGpaClaims = (vc: Record<string, unknown>, names: readonly string[], conds: Condition[] | undefined): GpaClaim[] =>
  (conds ?? []).flatMap((c) => (c.field === "gpa" && gpaWay(vc, names, c.value) === "proof" ? [{ t: c.value, ok: true }] : []));

const addressIn = (did: unknown): string => (typeof did === "string" ? /0x[0-9a-f]{64}$/i.exec(did)?.[0].toLowerCase() ?? "" : "");

/**
 * Một văn bằng có thoả điều kiện không. Giá trị chỉ lấy từ phần ĐƯỢC TIẾT LỘ (disclosedSubject): không lộ thì không đạt, dù người học
 * có thật sự đạt. Đơn vị cấp lấy từ `issuer` của văn bằng; với văn bằng đã qua phép kiểm của bộ xác minh thì địa chỉ này đã bị buộc
 * khớp khoá ký và gốc Merkle trên chuỗi. Giá trị ngoài danh mục (xếp loại lạ, năm không phải số) ⇒ không đạt, không đoán.
 */
export function conditionHolds(c: Condition, vc: Record<string, unknown>, proofs?: GpaClaim[]): { ok: boolean; why: string } {
  if (c.field === "issuer") {
    const a = addressIn(vc.issuer);
    return c.value.some((d) => addressIn(d) === a && a !== "") ? { ok: true, why: "" } : { ok: false, why: "đơn vị cấp văn bằng không nằm trong danh sách" };
  }
  if (c.field === "gpa") return gpaHolds(c.value, vc, proofs ?? []);
  const key = `vnu:${c.field}`;
  const subj = disclosedSubject(vc);
  const raw = subj[key];
  if (c.field === "classification" && (raw === undefined || raw === null || raw === "")) {
    // Không có xếp loại thật thì xét mục khẳng định đơn vị cấp ký sẵn, đúng bậc được hỏi. Chỉ `true` là đạt.
    const need = CLASSIFICATION_RANKS.find((r) => r.value === c.value);
    const claim = need && subj[thresholdName(need.rank)];
    if (claim === true) return { ok: true, why: "" };
    if (claim === false) return { ok: false, why: `xếp loại dưới ${c.value}` };
    if (claim !== undefined) return { ok: false, why: "mục khẳng định xếp loại sai kiểu nên không so được" };
  }
  if (raw === undefined || raw === null || raw === "") {
    return { ok: false, why: couldHide(vc, key) ? `${fieldLabel(key)} không được tiết lộ` : `văn bằng không ghi ${fieldLabel(key).toLowerCase()}` };
  }
  const got = String(raw);
  if (c.field === "majorCode") return c.value.includes(got) ? { ok: true, why: "" } : { ok: false, why: `mã ngành là ${got}` };
  if (c.field === "classification") {
    const have = CLASSIFICATION_RANKS.find((r) => r.value === got), need = CLASSIFICATION_RANKS.find((r) => r.value === c.value);
    if (!have || !need) return { ok: false, why: `xếp loại "${!need ? c.value : got}" không có trong danh mục nên không so được` };
    return have.rank >= need.rank ? { ok: true, why: "" } : { ok: false, why: `xếp loại là ${got}` };
  }
  const year = /^\d{4}$/.test(got) ? Number(got) : NaN;
  if (Number.isNaN(year)) return { ok: false, why: `năm tốt nghiệp "${got}" không phải số năm` };
  return year >= c.value[0] && year <= c.value[1] ? { ok: true, why: "" } : { ok: false, why: `tốt nghiệp năm ${year}` };
}

/**
 * GPA từ mốc `t`: mục khẳng định ký sẵn (đạt ở mốc ≥ t, hoặc không đạt ở mốc ≤ t), bằng chứng đã kiểm, hoặc điểm được tiết lộ.
 * Không có gì thì không xác định được, không bao giờ coi là đạt.
 */
function gpaHolds(t: number, vc: Record<string, unknown>, proofs: GpaClaim[]): { ok: boolean; why: string } {
  const subj = disclosedSubject(vc);
  const met = { ok: true, why: "" }, below = { ok: false, why: `GPA dưới ${formatGpa(t)}` };
  const own = proofs.filter((p) => p.t === t);
  if (own.some((p) => !p.ok)) return { ok: false, why: "bằng chứng GPA kèm theo không hợp lệ" };
  for (const mark of GPA_MARKS) {
    const claim = subj[gpaClaimName(mark)];
    if (claim === true && mark >= t) return met;
    if (claim === false && mark <= t) return below;
  }
  if (own.length > 0) return met;
  const raw = subj["vnu:gpa"];
  if (raw === undefined || raw === null || raw === "") {
    return { ok: false, why: `không xác định được GPA: ${couldHide(vc, "vnu:gpa") ? "điểm không được tiết lộ và không kèm bằng chứng" : "văn bằng không ghi điểm"}` };
  }
  const g = gpaTo100(String(raw));
  if (g === null) return { ok: false, why: `không xác định được GPA: "${String(raw)}" không đọc được theo thang 4` };
  return g >= t ? met : below;
}

/** Đối chiếu mọi điều kiện trên một tập văn bằng: từng điều kiện có văn bằng nào đạt không, và có văn bằng nào đạt ĐỒNG THỜI mọi điều kiện không. */
export function evalConditions(
  conds: Condition[], vcs: Record<string, unknown>[], proofsOf?: (vc: Record<string, unknown>, i: number) => GpaClaim[] | undefined,
): {
  items: { cond: Condition; met: boolean; why: string }[]; together: boolean;
} {
  const per = vcs.map((vc, i) => conds.map((c) => conditionHolds(c, vc, proofsOf?.(vc, i))));
  const items = conds.map((cond, i) => ({
    cond, met: per.some((r) => r[i]!.ok),
    why: per.length === 0 ? "chưa có văn bằng hợp lệ nào" : (per.find((r) => !r[i]!.ok) ?? per[0]!)[i]!.why,
  }));
  return { items, together: per.some((r) => r.every((x) => x.ok)) };
}

export function matchRequest(
  req: Pick<VpRequest, "types" | "fields" | "conditions">, report: ClientReport, vp: Record<string, unknown>,
): RequestMatch {
  const core = report.checks.filter((c) => c.scope === "presentation" && !c.advisory);
  const answer = core.find((c) => c.id === "request-answered");
  const others = core.filter((c) => c !== answer);
  // Người trình bày không qua kiểm thì không văn bằng nào được tính, dù bản thân văn bằng là thật.
  const presenter = others.some((c) => c.passed === false) ? false : others.some((c) => c.passed === null) ? null : true;
  const off = offTypes(req.types, report.vcTypeByVcId);
  const list = (Array.isArray(vp.verifiableCredential) ? vp.verifiableCredential : []).map((v: unknown, i) => {
    const vc = isObj(v) ? v : {};
    const id = typeof vc.id === "string" ? vc.id : `#${i + 1}`;
    const state = statusOf(ownChecksOf(report, id), []).state;
    const own = ownChecksOf(report, id).length === 0 ? false : state === "valid" ? true : state === "unknown" ? null : false;
    return { vc, own, type: report.vcTypeByVcId[id] as number | undefined, on: !off.includes(id), counted: presenter === true ? own : presenter === null && own !== false ? null : false };
  });
  const received = list.filter((x) => x.counted === true && x.on);
  const pending = list.filter((x) => x.counted === null && x.on);

  const types = (req.types ?? []).map((bit) => ({
    bit,
    state: received.some((x) => x.type === bit) ? "received" as const
      : pending.some((x) => x.type === undefined || x.type === bit) ? "unknown" as const : "missing" as const,
  }));
  const want = exactFields(req);
  const fields = want.map((name) => {
    const hiding = received.filter((x) => couldHide(x.vc, name) && fieldsOfType(x.type!).includes(name));
    return {
      name,
      state: received.some((x) => hasField(x.vc, name)) ? "given" as const
        // Còn văn bằng chưa kiểm được thì chưa biết nó có được tính không, loại gì: không nói người học giấu hay văn bằng không có.
        : pending.length > 0 ? "unknown" as const
          : hiding.some((x) => isComplete(x.vc, x.type!)) ? "withheld" as const
            : hiding.length > 0 ? "unclear" as const : "absent" as const,
    };
  });

  const typesIn = (s: TypeState) => types.filter((t) => t.state === s).map((t) => t.bit);
  const fieldsIn = (s: FieldState) => fields.filter((f) => f.state === s).map((f) => f.name);
  const invalid = list.filter((x) => x.own === false).length;
  // Điều kiện chỉ xét trên văn bằng đã được tính và đúng loại; còn văn bằng chưa kiểm được thì chưa kết luận "không đạt".
  const proven = report.gpaProofsByVcId ?? {};
  const ev = evalConditions(req.conditions ?? [], received.map((x) => x.vc),
    (vc) => (typeof vc.id === "string" && Object.hasOwn(proven, vc.id) ? proven[vc.id] : undefined));
  const conditions = ev.items.map((it) => {
    const text = describeCondition(it.cond);
    return it.met ? { text, state: "met" as const } : pending.length > 0 ? { text, state: "unknown" as const, why: it.why } : { text, state: "unmet" as const, why: it.why };
  });
  const condWrong = pending.length > 0 || ev.items.length === 0 ? [] : [
    ...conditions.filter((c) => c.state === "unmet").map((c) => `Không đáp ứng điều kiện "${c.text}": ${c.why}.`),
    ...(ev.items.every((i) => i.met) && !ev.together ? ["Không có văn bằng nào đáp ứng đồng thời mọi điều kiện."] : []),
  ];
  const wrong = [
    // passed === null = chuỗi không trả lời (verify.ts cố ý): "chưa kiểm được", không phải trả lời sai.
    ...(answer && answer.passed !== false ? [] : ["Trả lời không đúng người nhận hoặc không đúng mã một lần của yêu cầu này."]),
    ...(presenter === false ? ["Người trình bày hoặc bản trình bày không qua phép kiểm nên không văn bằng nào được tính."] : []),
    ...(invalid > 0 ? [`${invalid} văn bằng gửi về không hợp lệ nên không được tính.`] : []),
    ...(typesIn("missing").length > 0 ? [`Thiếu loại văn bằng: ${typeNames(typesIn("missing"))}.`] : []),
    ...(off.length > 0 ? [`${off.length} văn bằng không thuộc loại đã hỏi.`] : []),
    ...(fieldsIn("withheld").length > 0 ? [`Người học không đưa: ${fieldNames(fieldsIn("withheld"))}.`] : []),
    ...(fieldsIn("unclear").length > 0 ? [`Phần đã nhận không có: ${fieldNames(fieldsIn("unclear"))}. Không rõ do người học không đưa hay văn bằng không ghi.`] : []),
    ...(fieldsIn("absent").length > 0 ? [`Văn bằng hợp lệ đã nhận không có: ${fieldNames(fieldsIn("absent"))}.`] : []),
    ...condWrong,
  ];
  // overallValid là chốt cuối: phép chính nào chưa đạt mà chưa được gọi tên ở trên thì cũng không được coi là đủ.
  const state = wrong.length > 0 || report.overallValid === false ? false : report.overallValid === true && pending.length === 0 && answer?.passed === true ? true : null;
  const allHidden = list.every(({ vc }) => { const c = checkDisclosures(vc); return c.hidden > 0 && c.disclosed === 0; });
  return {
    state, types, fields, conditions, noContent: requiredFields(req).length === 0 && list.length > 0 && allHidden,
    problems: [
      ...wrong,
      ...(state === false && wrong.length === 0 ? ["Có phép kiểm không đạt, xem báo cáo bên dưới."] : []),
      ...(pending.length > 0 || report.overallValid === null || answer?.passed === null ? ["Có phép kiểm chuỗi chưa trả lời nên chưa đối chiếu hết. Hãy kiểm lại với chuỗi."] : []),
    ],
  };
}

/** Phía người học, trước khi gửi: loại và thuộc tính bên hỏi nêu mà các bản sắp gửi chưa có. */
export function answerGaps(
  req: Pick<VpRequest, "types" | "fields" | "conditions">, items: { vcType: number; vc: Record<string, unknown>; claims?: GpaClaim[] }[],
): { types: number[]; fields: string[]; conditions: string[] } {
  const ev = evalConditions(req.conditions ?? [], items.map((x) => x.vc), (_vc, i) => items[i]!.claims);
  return {
    types: (req.types ?? []).filter((bit) => !items.some((x) => x.vcType === bit)),
    fields: exactFields(req).filter((name) => !items.some((x) => hasField(x.vc, name))),
    // Ví tự kiểm trước khi gửi: chỉ báo, không chặn (người học vẫn có quyền gửi cái mình có).
    conditions: [
      ...ev.items.filter((i) => !i.met).map((i) => `${describeCondition(i.cond)} (${i.why})`),
      ...(ev.items.length > 0 && ev.items.every((i) => i.met) && !ev.together ? ["Không văn bằng nào đạt đồng thời mọi điều kiện"] : []),
    ],
  };
}

export const EACH_TYPE_NOTE = "Chọn nhiều loại nghĩa là cần đủ mỗi loại ít nhất một văn bằng.";
