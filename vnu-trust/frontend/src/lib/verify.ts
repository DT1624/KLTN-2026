/**
 * XÁC MINH TRONG TRÌNH DUYỆT, KHÔNG CẦN MÁY CHỦ
 * (docs/DESIGN_HOLDER_CUSTODY.md, Phụ lục C, mục C1-C2).
 *
 * Người xác minh nhận một `SharePayload` (đã giải mã bằng khoá trong `#k=`) rồi tự kiểm:
 * chữ ký, cây Merkle, rồi hỏi thẳng chuỗi. `passed: null` nghĩa là chuỗi không trả lời —
 * KHÔNG BAO GIỜ được coi là đạt (bài học #6).
 *
 * Phần `verifyPayload` không đụng `import.meta.env`, để chạy được dưới tsx (Node). Tầng
 * chuỗi (`chain.ts`) chỉ được nạp động bên trong `chainViews()`.
 */
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, verifySignature } from "./wallet";
import { leafOf, verifyProof } from "./merkle";
import { maskLabel } from "./constants";

export interface SharePayload {
  v: 2;
  vp: Record<string, unknown>;
  holderProof: string;
  holderPublicKeyHex: string;
  evidence: Array<{
    vcId: string;
    issuerAddress: string;
    issuerPublicKeyHex: string;
    vcType: number;
    statusIndex: number;
    merkleRoot: string;
    merkleProof: string[];
    proofValue: string;
  }>;
}

export interface ChainViews {
  getRoot(root: string): Promise<{
    exists: boolean; issuer: string; vcType: number; revoked: boolean; anchoredAt?: number;
    /** Số văn bằng trong lô và thời điểm thu hồi gốc (giây Unix, 0 = chưa); cùng lời gọi get_root, chỉ để hiển thị. */
    count?: number; revokedAt?: number;
  } | null>;
  /** Cả dải bit trạng thái (16384 byte) của đơn vị cấp; purpose 0 thu hồi, 1 tạm ngưng, 2 đã dùng. */
  getStatusList(issuer: string, purpose: 0 | 1 | 2): Promise<Uint8Array | null>;
  hasActiveDid(address: string): Promise<boolean | null>;
  isActiveIssuer(address: string): Promise<boolean | null>;
  /** Mọi chỉ số trạng thái của một lô đã neo (vc_anchor::get_root_indices); gốc chưa neo ⇒ []; không đọc được ⇒ null. Đối số chỉ có gốc. */
  getRootIndices(root: string): Promise<number[] | null>;
}

export type CheckGroup = "integrity" | "issuer" | "validity";
/**
 * Một dữ kiện chi tiết của phép kiểm, CHỈ để hiển thị (không ảnh hưởng kết luận). Lấy từ dữ liệu đã có trong
 * lượt xác minh, không gọi thêm chuỗi. `kind`: hex = chuỗi khoá/địa chỉ/băm; time = ngày giờ ISO.
 */
export interface CheckFact { label: string; value: string; kind?: "hex" | "time" }
export interface ClientCheck {
  group: CheckGroup;
  name: string;
  passed: boolean | null;
  detail: string;
  advisory?: boolean;
  vcId?: string;
  facts?: CheckFact[];
}
export interface ClientReport {
  overallValid: boolean | null;
  checks: ClientCheck[];
  /** Loại văn bằng lấy từ CHUỖI (root.vcType), không phải từ bằng chứng do người giữ tự khai. */
  vcTypeByVcId: Record<string, number>;
  /** Thời điểm neo (giây Unix, từ chuỗi) theo vcId; chỉ để hiển thị, không ảnh hưởng kết luận. */
  anchoredAtByVcId?: Record<string, number>;
  /**
   * Nội dung văn bằng có xác thực không, theo vcId: true khi MỌI phép kiểm chính (không tính tham khảo) của
   * nhóm toàn vẹn và nhóm đơn vị cấp cho văn bằng đó đều đạt, VÀ mọi phép toàn vẹn của cả bản trình bày đều đạt.
   * Có phép không đạt ⇒ false; còn phép chuỗi chưa trả lời ⇒ null. Giao diện chỉ hiện nội dung khi true.
   * Không xét nhóm hiệu lực: văn bằng đã thu hồi vẫn là nội dung thật của đơn vị cấp.
   */
  authenticByVcId: Record<string, boolean | null>;
}

/** Gộp trạng thái các phép kiểm: có false ⇒ false; còn null ⇒ null; còn lại true. Danh sách rỗng ⇒ false. */
const combine = (xs: ClientCheck[]): boolean | null =>
  xs.length === 0 || xs.some((c) => c.passed === false) ? false : xs.some((c) => c.passed === null) ? null : true;

// Tên loại VC theo bit vcType (khớp constants.move). Chép từ vcBuild.ts (vcKindOf + TYPE_NAME):
// không import vcBuild vì nó kéo theo backend.ts/import.meta.env.
const typeNameOf = (vcType: number): string =>
  vcType === 8 ? "VNUTranscriptCredential" : vcType === 16 ? "VNUMicroCredential" : "VNUDegreeCredential";

/** Địa chỉ chuẩn hoá: thường, có 0x, đủ 64 hex. */
const normAddr = (a: unknown): string => {
  if (typeof a !== "string") return "";
  const h = a.toLowerCase().replace(/^0x/, "");
  return "0x" + h.padStart(64, "0");
};

/** Địa chỉ ở đuôi một DID `did:vnu:<addr>` hoặc dạng cũ `did:vnu:<role>:<addr>`; không đúng dạng thì chuỗi rỗng. */
const didAddress = (did: unknown): string =>
  typeof did === "string" && did.includes(":") ? normAddr(did.slice(did.lastIndexOf(":") + 1)) : "";

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

const triState = (v: boolean | null, ok: string, bad: string, unknown: string): { passed: boolean | null; detail: string } =>
  v === null ? { passed: null, detail: unknown } : v ? { passed: true, detail: ok } : { passed: false, detail: bad };

/**
 * Đọc trạng thái (đã dùng / thu hồi / tạm ngưng) của một chỉ số bằng CẢ dải bit của đơn vị cấp
 * (không đọc theo chỉ số, nên fullnode không biết chỉ số nào đang được kiểm). Mỗi (đơn vị cấp, purpose)
 * chỉ một lời gọi trong đời reader. Bất kỳ dải nào không đọc được, hoặc chỉ số ngoài [0,131071] ⇒ null.
 */
export function statusReader(
  views: ChainViews,
): (issuer: string, index: number) => Promise<{ used: boolean; revoked: boolean; suspended: boolean } | null> {
  const MAX_INDEX = 131071;
  const listCache = new Map<string, Promise<Uint8Array | null>>();
  const getList = (a: string, purpose: 0 | 1 | 2) => {
    const k = `${a.toLowerCase()}|${purpose}`;
    let v = listCache.get(k);
    if (!v) listCache.set(k, (v = views.getStatusList(a, purpose).catch(() => null)));
    return v;
  };
  const bitAt = (b: Uint8Array, i: number): boolean => (b[i >> 3]! & (0x80 >> (i & 7))) !== 0;
  return async (issuer, index) => {
    const [lRev, lSus, lUsed] = await Promise.all([getList(issuer, 0), getList(issuer, 1), getList(issuer, 2)]);
    const idxValid = Number.isInteger(index) && index >= 0 && index <= MAX_INDEX;
    return lRev && lSus && lUsed && idxValid && lRev.length > index >> 3 && lSus.length > index >> 3 && lUsed.length > index >> 3
      ? { used: bitAt(lUsed, index), revoked: bitAt(lRev, index), suspended: bitAt(lSus, index) }
      : null;
  };
}

export async function verifyPayload(p: SharePayload, views: ChainViews, now: number = Date.now()): Promise<ClientReport> {
  const checks: ClientCheck[] = [];
  const vcTypeByVcId: Record<string, number> = {};
  const anchoredAtByVcId: Record<string, number> = {};
  const add = (
    group: CheckGroup,
    name: string,
    passed: boolean | null,
    detail: string,
    extra?: { advisory?: boolean; vcId?: string; facts?: CheckFact[] },
  ) => {
    checks.push({ group, name, passed, detail, ...(extra ?? {}) });
  };
  // Dữ kiện hiển thị: bỏ mục rỗng; giây Unix > 0 đổi sang ISO.
  const hex = (label: string, value: unknown): CheckFact[] =>
    typeof value === "string" && value !== "" ? [{ label, value, kind: "hex" }] : [];
  const txt = (label: string, value: unknown): CheckFact[] =>
    value !== undefined && value !== null && value !== "" ? [{ label, value: String(value) }] : [];
  const time = (label: string, value: unknown): CheckFact[] => {
    const ms = typeof value === "number" ? (value > 0 ? value * 1000 : NaN) : typeof value === "string" ? Date.parse(value) : NaN;
    return Number.isNaN(ms) ? [] : [{ label, value: new Date(ms).toISOString(), kind: "time" }];
  };

  // Gọi view an toàn: ném lỗi cũng coi là null (chuỗi không trả lời).
  const rootCache = new Map<string, Promise<Awaited<ReturnType<ChainViews["getRoot"]>>>>();
  const indicesCache = new Map<string, Promise<number[] | null>>();
  const didCache = new Map<string, Promise<boolean | null>>();
  const issuerCache = new Map<string, Promise<boolean | null>>();
  const safe = <T>(f: () => Promise<T | null>): Promise<T | null> => f().catch(() => null);
  const getRoot = (r: string) => {
    let v = rootCache.get(r);
    if (!v) rootCache.set(r, (v = safe(() => views.getRoot(r))));
    return v;
  };
  const getIndices = (r: string) => {
    let v = indicesCache.get(r);
    if (!v) indicesCache.set(r, (v = safe(async () => views.getRootIndices(r))));
    return v;
  };
  const hasDid = (a: string) => {
    let v = didCache.get(a);
    if (!v) didCache.set(a, (v = safe(() => views.hasActiveDid(a))));
    return v;
  };
  const isIssuer = (a: string) => {
    let v = issuerCache.get(a);
    if (!v) issuerCache.set(a, (v = safe(() => views.isActiveIssuer(a))));
    return v;
  };

  // Một reader cho cả lượt xác minh: đệm dải bit theo (đơn vị cấp, purpose).
  const readStatus = statusReader(views);

  const vp = isObj(p?.vp) ? p.vp : {};
  const holderDid = typeof vp.holder === "string" ? vp.holder : "";
  const holderAddr = didAddress(holderDid);
  const vcs: unknown[] = Array.isArray(vp.verifiableCredential) ? vp.verifiableCredential : [];
  const evs: unknown[] = Array.isArray(p?.evidence) ? p.evidence : [];

  // ---------- người giữ văn bằng ----------
  let holderSigOk = false;
  try {
    holderSigOk = verifySignature(p.holderPublicKeyHex, canonicalize(p.vp), p.holderProof);
  } catch {
    holderSigOk = false;
  }
  add("integrity", "Chữ ký của người giữ văn bằng", holderSigOk,
    holderSigOk ? "Bản trình bày đúng là do chủ khoá công khai ký, chưa bị sửa." : "Chữ ký người giữ văn bằng không khớp nội dung bản trình bày.",
    { facts: [...hex("Khoá công khai người giữ", p?.holderPublicKeyHex), ...txt("Thuật toán chữ ký", "Ed25519")] });

  let holderKeyAddr = "";
  try {
    holderKeyAddr = normAddr(addressFromPublicKeyHex(p.holderPublicKeyHex));
  } catch {
    holderKeyAddr = "";
  }
  const holderKeyOk = holderKeyAddr !== "" && holderKeyAddr === holderAddr;
  add("integrity", "Khoá người giữ khớp DID", holderKeyOk,
    holderKeyOk ? "Địa chỉ dẫn từ khoá công khai trùng địa chỉ trong DID người giữ." : "Khoá công khai không sinh ra địa chỉ trong DID người giữ văn bằng.",
    { facts: [...hex("Địa chỉ suy ra từ khoá", holderKeyAddr), ...hex("Địa chỉ trong DID", holderAddr)] });

  add("integrity", "Có ít nhất một văn bằng", vcs.length > 0,
    vcs.length > 0 ? `Bản trình bày có ${vcs.length} văn bằng.` : "Bản trình bày không chứa văn bằng nào.");
  const countOk = evs.length === vcs.length;
  add("integrity", "Bằng chứng đủ cho mọi văn bằng", countOk,
    countOk ? "Mỗi văn bằng có đúng một mục bằng chứng." : `Có ${vcs.length} văn bằng nhưng ${evs.length} mục bằng chứng.`);

  // DID người giữ còn hoạt động (một lần cho cả bản trình bày)
  if (holderAddr) {
    const t = triState(await hasDid(holderAddr), "DID người giữ đang hoạt động trên chuỗi.",
      "DID người giữ văn bằng không còn hoạt động trên chuỗi.", "Không đọc được chuỗi để kiểm DID người giữ.");
    add("validity", "DID người giữ còn hoạt động", t.passed, t.detail, { facts: hex("DID người giữ", holderDid) });
  } else {
    add("validity", "DID người giữ còn hoạt động", false, "Không rút được địa chỉ từ DID người giữ văn bằng.");
  }

  // ---------- từng văn bằng ----------
  for (let i = 0; i < vcs.length; i++) {
    const vc = vcs[i];
    const ev = evs[i];
    if (!isObj(vc) || !isObj(ev)) {
      add("integrity", "Cấu trúc văn bằng và bằng chứng", false, `Văn bằng thứ ${i + 1} hoặc bằng chứng của nó sai cấu trúc.`);
      continue;
    }
    const vcId = typeof vc.id === "string" ? vc.id : `#${i + 1}`;
    const ex = { vcId };
    const e = ev as unknown as SharePayload["evidence"][number];

    // integrity
    const idOk = e.vcId === vc.id && typeof vc.id === "string";
    add("integrity", "Bằng chứng đúng văn bằng", idOk,
      idOk ? "Mã văn bằng trùng mã trong bằng chứng." : "Mã văn bằng không trùng mã trong bằng chứng.",
      { ...ex, facts: [...hex("Mã văn bằng", vc.id), ...hex("Mã trong bằng chứng", e.vcId)] });
    let merkleOk = false;
    let contentHash = "";
    try {
      contentHash = sha3_256Hex(vc);
      merkleOk = verifyProof(leafOf(contentHash), e.merkleProof, e.merkleRoot);
    } catch {
      merkleOk = false;
    }
    add("integrity", "Văn bằng nằm trong gốc Merkle", merkleOk,
      merkleOk ? "Nội dung văn bằng khớp gốc Merkle đã neo." : "Nội dung văn bằng không dẫn tới gốc Merkle trong bằng chứng (văn bằng hoặc bằng chứng đã bị sửa).",
      { ...ex, facts: [
        ...hex("Mã băm nội dung (SHA3-256)", contentHash), ...hex("Gốc Merkle", e.merkleRoot),
        ...(Array.isArray(e.merkleProof) ? txt("Số tầng bằng chứng", e.merkleProof.length) : []),
      ] });

    // issuer
    const issuerAddr = normAddr(e.issuerAddress);
    const sigOk = (() => {
      try {
        return verifySignature(e.issuerPublicKeyHex, canonicalize(vc), e.proofValue);
      } catch {
        return false;
      }
    })();
    add("issuer", "Chữ ký của đơn vị cấp", sigOk,
      sigOk ? "Chữ ký đơn vị cấp đúng với nội dung văn bằng." : "Chữ ký đơn vị cấp không khớp nội dung văn bằng.",
      { ...ex, facts: [...hex("Khoá công khai đơn vị cấp", e.issuerPublicKeyHex), ...txt("Thuật toán chữ ký", "Ed25519")] });

    let keyAddr = "";
    try {
      keyAddr = normAddr(addressFromPublicKeyHex(e.issuerPublicKeyHex));
    } catch {
      keyAddr = "";
    }
    const vcIssuerAddr = didAddress(vc.issuer);
    const issuerAddrOk = keyAddr !== "" && keyAddr === issuerAddr && issuerAddr === vcIssuerAddr;
    add("issuer", "Khoá đơn vị cấp khớp địa chỉ", issuerAddrOk,
      issuerAddrOk ? "Khoá công khai, địa chỉ trong bằng chứng và DID đơn vị cấp trùng nhau."
        : "Khoá công khai của đơn vị cấp không khớp địa chỉ trong bằng chứng hoặc DID đơn vị cấp trong văn bằng.",
      { ...ex, facts: [
        ...hex("Địa chỉ suy ra từ khoá", keyAddr), ...hex("Địa chỉ trong bằng chứng", issuerAddr),
        ...hex("Địa chỉ trong DID đơn vị cấp", vcIssuerAddr),
      ] });

    const root = await getRoot(e.merkleRoot);
    if (root === null) {
      const d = "Không đọc được chuỗi để kiểm gốc Merkle.";
      add("issuer", "Gốc Merkle có trên chuỗi", null, d, ex);
      add("issuer", "Gốc Merkle do đúng đơn vị cấp neo", null, d, ex);
      add("issuer", "Loại văn bằng khớp loại đã neo", null, d, ex);
    } else if (!root.exists) {
      add("issuer", "Gốc Merkle có trên chuỗi", false, "Gốc Merkle không có trên chuỗi: văn bằng chưa từng được neo.", ex);
      add("issuer", "Gốc Merkle do đúng đơn vị cấp neo", false, "Không kiểm được vì gốc Merkle không có trên chuỗi.", ex);
      add("issuer", "Loại văn bằng khớp loại đã neo", false, "Không kiểm được vì gốc Merkle không có trên chuỗi.", ex);
    } else {
      add("issuer", "Gốc Merkle có trên chuỗi", true, "Gốc Merkle đã được neo trên chuỗi.",
        { ...ex, facts: [...hex("Gốc Merkle", e.merkleRoot), ...(Number(root.count) > 0 ? txt("Số văn bằng trong lô", Number(root.count)) : [])] });
      const who = normAddr(root.issuer) === issuerAddr;
      add("issuer", "Gốc Merkle do đúng đơn vị cấp neo", who,
        who ? "Người neo gốc trên chuỗi chính là đơn vị cấp ghi trong văn bằng." : "Gốc Merkle trên chuỗi do một địa chỉ khác neo, không phải đơn vị cấp ghi trong văn bằng.",
        { ...ex, facts: [...hex("Người neo (theo chuỗi)", normAddr(root.issuer)), ...time("Thời điểm neo", root.anchoredAt)] });
      const types = Array.isArray(vc.type) ? vc.type : [];
      vcTypeByVcId[vcId] = Number(root.vcType);
      if (typeof root.anchoredAt === "number" && root.anchoredAt > 0) anchoredAtByVcId[vcId] = root.anchoredAt;
      const nameOk = types.includes(typeNameOf(Number(root.vcType)));
      const evOk = Number(e.vcType) === Number(root.vcType);
      const kindOk = nameOk && evOk;
      add("issuer", "Loại văn bằng khớp loại đã neo", kindOk,
        kindOk ? "Loại văn bằng khớp loại đã khai khi neo."
          : !evOk ? "Loại văn bằng người giữ khai trong bằng chứng khác loại đã neo trên chuỗi."
            : "Loại văn bằng trong nội dung khác loại đã khai khi neo gốc.",
        { ...ex, facts: [
          ...txt("Loại đã neo (theo chuỗi)", maskLabel(Number(root.vcType))),
          ...(evOk ? [] : txt("Loại người giữ khai", maskLabel(Number(e.vcType)))),
        ] });
    }

    if (issuerAddr) {
      const t = triState(await hasDid(issuerAddr), "DID đơn vị cấp đang hoạt động trên chuỗi.",
        "DID đơn vị cấp không còn hoạt động trên chuỗi; văn bằng đã neo trước đó vẫn có thể hợp lệ, cần cấp trên xem xét.",
        "Không đọc được chuỗi để kiểm DID đơn vị cấp.");
      add("issuer", "DID đơn vị cấp còn hoạt động", t.passed, t.detail, { advisory: true, vcId });
      const a = triState(await isIssuer(issuerAddr), "Đơn vị cấp vẫn đang được cấp trên tin cậy.",
        "Đơn vị cấp đã bị tạm ngưng hoặc thu hồi quyền; văn bằng thật đã cấp trước đó vẫn có thể còn hiệu lực, cần cấp trên xem xét.",
        "Không đọc được chuỗi để kiểm quyền đơn vị cấp.");
      add("issuer", "Đơn vị cấp còn được tin cậy", a.passed, a.detail, { advisory: true, vcId });
    } else {
      add("issuer", "DID đơn vị cấp còn hoạt động", false, "Không rút được địa chỉ đơn vị cấp.", ex);
    }

    // validity
    if (root === null) {
      add("validity", "Gốc Merkle chưa bị thu hồi", null, "Không đọc được chuỗi để kiểm gốc Merkle.", ex);
    } else {
      add("validity", "Gốc Merkle chưa bị thu hồi", root.exists ? !root.revoked : false,
        !root.exists ? "Gốc Merkle không có trên chuỗi." : root.revoked ? "Gốc Merkle đã bị thu hồi: cả lô văn bằng mất hiệu lực." : "Gốc Merkle chưa bị thu hồi.",
        { ...ex, facts: root.exists && root.revoked ? time("Thời điểm thu hồi", root.revokedAt) : [] });
    }

    const sIdx = Number(e.statusIndex);
    const st = await readStatus(issuerAddr, sIdx);
    if (st === null) {
      const d = "Không đọc được chuỗi để kiểm trạng thái văn bằng.";
      add("validity", "Chỉ số trạng thái đã được cấp", null, d, ex);
      add("validity", "Văn bằng chưa bị thu hồi", null, d, ex);
      add("validity", "Văn bằng không bị tạm ngưng", null, d, ex);
    } else {
      add("validity", "Chỉ số trạng thái đã được cấp", st.used,
        st.used ? "Chỉ số trạng thái đã được đơn vị cấp sử dụng." : "Chỉ số trạng thái chưa từng được cấp trên chuỗi.",
        { ...ex, facts: txt("Chỉ số trạng thái", Number.isInteger(sIdx) ? sIdx : undefined) });
      add("validity", "Văn bằng chưa bị thu hồi", !st.revoked,
        st.revoked ? "Văn bằng đã bị thu hồi." : "Văn bằng chưa bị thu hồi.", ex);
      add("validity", "Văn bằng không bị tạm ngưng", !st.suspended,
        st.suspended ? "Văn bằng đang bị tạm ngưng." : "Văn bằng không bị tạm ngưng.", ex);
    }

    // Chỉ số phải thuộc đúng lô đã neo: đọc cả danh sách chỉ số của gốc (không gửi chỉ số nào cho nút), kiểm cục bộ.
    const rootIdx = await getIndices(e.merkleRoot);
    if (rootIdx === null) {
      add("validity", "Chỉ số thuộc đúng lô đã neo", null, "Không đọc được chuỗi để kiểm chỉ số thuộc lô đã neo.", ex);
    } else {
      const inRoot = rootIdx.includes(sIdx);
      add("validity", "Chỉ số thuộc đúng lô đã neo", inRoot,
        inRoot ? "Chỉ số trạng thái nằm trong danh sách chỉ số của lô đã neo." : "Chỉ số trạng thái không thuộc lô đã neo (văn bằng có thể bị neo lại vào gốc khác).",
        { ...ex, facts: txt("Số chỉ số của lô (theo chuỗi)", rootIdx.length) });
    }

    const cs = Array.isArray(vc.credentialStatus) ? vc.credentialStatus : [];
    const idxOk = cs.length > 0 && cs.every((s) => isObj(s) && Number(s.statusListIndex) === Number(e.statusIndex));
    add("validity", "Chỉ số trạng thái khớp bằng chứng", idxOk,
      idxOk ? "Mọi chỉ số trạng thái trong văn bằng trùng chỉ số trong bằng chứng." : "Chỉ số trạng thái ghi trong văn bằng khác chỉ số trong bằng chứng, hoặc văn bằng không có thông tin trạng thái.", ex);

    const from = typeof vc.validFrom === "string" ? Date.parse(vc.validFrom) : NaN;
    const fromOk = !Number.isNaN(from) && from <= now;
    add("validity", "Văn bằng đã có hiệu lực", fromOk,
      fromOk ? "Đã tới ngày bắt đầu hiệu lực." : "Chưa tới ngày bắt đầu hiệu lực (hoặc ngày không hợp lệ).",
      { ...ex, facts: time("Bắt đầu hiệu lực", vc.validFrom) });
    if (vc.validUntil !== undefined) {
      const until = typeof vc.validUntil === "string" ? Date.parse(vc.validUntil) : NaN;
      const untilOk = !Number.isNaN(until) && now < until;
      add("validity", "Văn bằng chưa hết hạn", untilOk,
        untilOk ? "Văn bằng còn trong thời hạn." : "Văn bằng đã hết hạn (hoặc ngày hết hạn không hợp lệ).",
        { ...ex, facts: time("Hết hạn", vc.validUntil) });
    }

    const subj = isObj(vc.credentialSubject) ? vc.credentialSubject.id : undefined;
    const subjOk = typeof subj === "string" && subj === holderDid && subj !== vc.issuer;
    add("validity", "Văn bằng cấp cho đúng người giữ", subjOk,
      subjOk ? "Chủ thể văn bằng chính là người trình bày và khác đơn vị cấp." : "Chủ thể văn bằng không phải người trình bày, hoặc trùng với đơn vị cấp.",
      { ...ex, facts: [...hex("DID chủ thể văn bằng", subj), ...hex("DID người trình bày", holderDid)] });
  }

  const core = checks.filter((c) => !c.advisory);
  const overallValid: boolean | null = core.some((c) => c.passed === false)
    ? false
    : core.some((c) => c.passed === null)
      ? null
      : true;
  // Nội dung chỉ được coi là xác thực khi bản trình bày nguyên vẹn (chữ ký và khoá người giữ, đủ bằng chứng,
  // cấu trúc) và văn bằng đó qua hết phép toàn vẹn + đơn vị cấp. Phép không gắn vcId ở nhóm toàn vẹn là của cả VP.
  const vpIntegrity = combine(core.filter((c) => c.group === "integrity" && c.vcId === undefined));
  const authenticByVcId: Record<string, boolean | null> = {};
  for (const id of new Set(core.filter((c) => c.vcId !== undefined).map((c) => c.vcId!))) {
    const own = combine(core.filter((c) => c.vcId === id && (c.group === "integrity" || c.group === "issuer")));
    authenticByVcId[id] = vpIntegrity === false || own === false ? false : vpIntegrity === null || own === null ? null : true;
  }
  return { overallValid, checks, vcTypeByVcId, anchoredAtByVcId, authenticByVcId };
}

const toU = (x: unknown): number => Number(x);

/** Bọc `view()` của chain.ts. Không cấu hình chuỗi hoặc lỗi mạng ⇒ null, không ném. */
export function chainViews(): ChainViews {
  // Tối đa 3 lời gọi view đồng thời tới fullnode (nút công khai giới hạn tần suất).
  const MAX_INFLIGHT = 3;
  let inflight = 0;
  const waiting: Array<() => void> = [];
  let chainDown = false; // cầu dao của instance này (một lần xác minh)
  const acquire = (): Promise<void> =>
    inflight < MAX_INFLIGHT ? (inflight++, Promise.resolve()) : new Promise<void>((ok) => waiting.push(ok));
  const release = () => {
    const next = waiting.shift();
    if (next) next(); // chuyển nguyên suất cho người chờ
    else inflight--;
  };
  const sleep = (ms: number) => new Promise<void>((ok) => setTimeout(ok, ms));
  const RETRY_WAIT_MS = [300, 700, 1500];
  const FAST_FAIL_MS = 2000; // lỗi đến sau mốc này coi là nút treo, không thử lại
  // Thử lại khi 429 (mã HTTP chain.ts gắn vào ChainError, hoặc thông điệp) và lỗi mạng; abort Move / 4xx khác / hết giờ thì không.
  const retryable = (e: unknown): boolean => {
    // Mã HTTP do chain.ts gắn vào ChainError: 429 luôn thử lại, kể cả khi thông điệp không nhắc "429".
    if ((e as { status?: unknown } | null)?.status === 429) return true;
    const m = e instanceof Error ? e.message : String(e);
    return /429|too many|rate.?limit|Không kết nối được fullnode|failed to fetch|networkerror/i.test(m);
  };
  const call = async (pick: "getRoot" | "getStatusList" | "hasActiveDid" | "isActiveIssuer" | "getRootIndices", args: unknown[]): Promise<unknown[] | null> => {
    try {
      const c = await import("./chain");
      if (!c.chainConfigured()) return null;
      // Dùng VIEW.getStatusList nếu chain.ts đã khai; chưa thì dựng tên từ VIEW.getStatus (cùng module status_list).
      const V = c.VIEW as Record<string, string>;
      const fn = pick === "getStatusList" ? (V.getStatusList ?? V.getStatus!.replace(/::get_status$/, "::get_status_list")) : V[pick]!;
      for (let attempt = 0; ; attempt++) {
        await acquire();
        const t0 = Date.now();
        try {
          const r = await c.view<unknown[]>(fn, args);
          chainDown = false; // nút đã trả lời: các lời gọi sau thử lại bình thường
          return Array.isArray(r) ? r : null;
        } catch (e) {
          // Chỉ thử lại lỗi đến NHANH (429, bị chặn CORS). Lỗi sau một lần treo lâu là nút không trả lời:
          // thử lại sẽ nhân thời gian chờ của người xác minh.
          const slow = Date.now() - t0 > FAST_FAIL_MS;
          const retry = retryable(e);
          // Cầu dao: một lời gọi hết lượt thử mà vẫn lỗi retryable, hoặc nút treo ⇒ chuỗi bị chặn.
          if (slow || (retry && attempt >= RETRY_WAIT_MS.length)) chainDown = true;
          if (chainDown || !retry || attempt >= RETRY_WAIT_MS.length) return null;
        } finally {
          release();
        }
        await sleep(RETRY_WAIT_MS[attempt]! + Math.floor(Math.random() * 100));
        if (chainDown) return null; // lời gọi khác đã kết luận chuỗi bị chặn: không gọi thêm
      }
    } catch {
      return null;
    }
  };
  // Gom getRoot theo gốc trong một instance: các lời gọi song song cùng gốc dùng chung một Promise.
  const rootMemo = new Map<string, Promise<Awaited<ReturnType<ChainViews["getRoot"]>>>>();
  const indicesMemo = new Map<string, Promise<number[] | null>>();
  const hashArgOf = async (hex: string) => (await import("./chain")).hashArg(hex);
  return {
    getRoot(root) {
      const k = root.toLowerCase();
      let v = rootMemo.get(k);
      if (!v) {
        v = (async () => {
          let arg: string;
          try {
            arg = await hashArgOf(root);
          } catch {
            return null;
          }
          const r = await call("getRoot", [arg]);
          if (!r || r.length < 6) return null;
          return {
            exists: r[0] === true, issuer: String(r[1]), vcType: toU(r[2]), revoked: r[5] === true, anchoredAt: toU(r[4]),
            count: toU(r[3]), revokedAt: r.length > 6 ? toU(r[6]) : 0,
          };
        })();
        rootMemo.set(k, v);
        // Không đệm kết quả null: lần hỏi sau (ví dụ tải lại) được thử lại.
        void v.then((x) => { if (x === null && rootMemo.get(k) === v) rootMemo.delete(k); });
      }
      return v;
    },
    getRootIndices(root) {
      const k = root.toLowerCase();
      let v = indicesMemo.get(k);
      if (!v) {
        v = (async () => {
          let arg: string;
          try {
            arg = await hashArgOf(root);
          } catch {
            return null;
          }
          const r = await call("getRootIndices", [arg]);
          // vector<u64> = mảng chuỗi số nguyên không âm trong phần tử đầu; sai dạng ⇒ null (không đạt).
          if (!r || !Array.isArray(r[0])) return null;
          const out: number[] = [];
          for (const x of r[0] as unknown[]) {
            if ((typeof x !== "string" && typeof x !== "number") || !/^\d+$/.test(String(x))) return null;
            out.push(Number(x));
          }
          return out;
        })();
        indicesMemo.set(k, v);
        void v.then((x) => { if (x === null && indicesMemo.get(k) === v) indicesMemo.delete(k); });
      }
      return v;
    },
    async getStatusList(issuer, purpose) {
      // purpose là u8 của view: gửi dạng số (bài học #17).
      const r = await call("getStatusList", [issuer, purpose]);
      if (!r || typeof r[0] !== "string") return null;
      const h = r[0].replace(/^0x/, "");
      if (h.length !== 32768 || !/^[0-9a-fA-F]+$/.test(h)) return null;
      const out = new Uint8Array(16384);
      for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
      return out;
    },
    async hasActiveDid(address) {
      const r = await call("hasActiveDid", [address]);
      return r && typeof r[0] === "boolean" ? r[0] : null;
    },
    async isActiveIssuer(address) {
      const r = await call("isActiveIssuer", [address]);
      return r && typeof r[0] === "boolean" ? r[0] : null;
    },
  };
}
