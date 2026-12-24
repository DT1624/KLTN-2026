/**
 * Chứng minh "GPA ≥ t" không lộ điểm: cam kết Pedersen + bằng chứng khoảng theo bit trên ristretto255. THỬ NGHIỆM: ghép từ
 * thành phần chuẩn, chưa được bên ngoài rà soát.
 *
 *   cấp         C = g·G + r·H   (g = GPA × 100; H sinh bằng băm vào nhóm nên không ai biết log_G H)
 *   chứng minh  d = g − t = Σ 2^i b_i (9 bit); C_i = b_i·G + r_i·H với Σ 2^i r_i = r, nên Σ 2^i C_i = C − t·G;
 *               mỗi C_i kèm chứng minh OR Schnorr "biết log_H của C_i hoặc của C_i − G"
 *   thử thách   một e cho mọi bit = hashToScalar(các phần, mỗi phần có 4 byte độ dài đứng trước): nhãn phiên bản, G, H, C, t,
 *               C_0..C_8, A0_0..A0_8, A1_0..A1_8, contentHash, vcId, aud, nonce
 *   kiểm        e0 lưu trong bằng chứng, e1 = e − e0;  z0·H = A0 + e0·C_i;  z1·H = A1 + e1·(C_i − G)
 *
 * Điểm: 32 byte ristretto255 dạng hex thường. Vô hướng: 64 hex thường, big-endian, nhỏ hơn bậc nhóm. Thuần, chạy được dưới tsx.
 */
import { ristretto255, ristretto255_hasher } from "@noble/curves/ed25519";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils";
import { GPA_COMMIT } from "./catalog";
import { OPENINGS_KEY } from "./selectiveDisclosure";

export const GPA_PROOF_VERSION = "vnu-trust/gpa-proof/v1";
/** Khoá của bằng chứng trong bản trình bày (nằm trong phần người học ký). */
export const GPA_PROOFS_KEY = "vnu:gpaProofs";
const CHALLENGE_DST = "vnu-trust/gpa-proof/v1/challenge";
const H_LABEL = "vnu-trust/gpa-commit/v1/H";
const H_DST = "vnu-trust/gpa-commit/v1/H-ristretto255";
const BITS = 9;
const GPA_MAX = 400;

const Point = ristretto255.Point;
type Pt = InstanceType<typeof Point>;
const L = Point.Fn.ORDER;
const G = Point.BASE;
const H = ristretto255_hasher.hashToCurve(utf8ToBytes(H_LABEL), { DST: H_DST }) as unknown as Pt;

export interface GpaOpening { g: number; r: string }
/** Ngữ cảnh gắn bằng chứng; bên kiểm PHẢI tự dựng từ giá trị mình mong đợi, không lấy từ bằng chứng. */
export interface GpaContext { contentHash: string; vcId: string; aud: string; nonce: string }
export interface GpaBit { c: string; a0: string; a1: string; e0: string; z0: string; z1: string }
export interface GpaProof { v: typeof GPA_PROOF_VERSION; t: number; bits: GpaBit[] }
export interface GpaProofEntry { vcId: string; proof: GpaProof }
/** Kết quả kiểm một bằng chứng kèm theo: `ok: false` = có bằng chứng nhưng hỏng. */
export interface GpaClaim { t: number; ok: boolean }

const mod = (x: bigint): bigint => ((x % L) + L) % L;
// multiply của noble ném lỗi với 0.
const mul = (P: Pt, s: bigint): Pt => (s === 0n ? Point.ZERO : P.multiply(s));
const scalarHex = (s: bigint): string => s.toString(16).padStart(64, "0");
const pointHex = (P: Pt): string => bytesToHex(P.toBytes());
const HEX32 = /^[0-9a-f]{64}$/;
function scalar(x: unknown): bigint {
  if (typeof x !== "string" || !HEX32.test(x)) throw new Error("vô hướng sai dạng");
  const s = BigInt(`0x${x}`);
  if (s >= L) throw new Error("vô hướng không chuẩn tắc");
  return s;
}
function point(x: unknown): Pt {
  if (typeof x !== "string" || !HEX32.test(x)) throw new Error("điểm sai dạng");
  return Point.fromBytes(hexToBytes(x)); // từ chối mã không chuẩn tắc
}
function randomScalar(): bigint {
  for (;;) {
    const s = mod(BigInt(`0x${bytesToHex(randomBytes(64))}`));
    if (s !== 0n) return s;
  }
}
const isGpa = (n: unknown): n is number => typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= GPA_MAX;
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const exactKeys = (x: unknown, keys: string[]): x is Record<string, unknown> =>
  isObj(x) && Object.keys(x).length === keys.length && keys.every((k) => Object.hasOwn(x, k));

function challenge(C: Pt, t: number, points: Pt[], ctx: GpaContext): bigint {
  const parts = [
    utf8ToBytes(GPA_PROOF_VERSION), G.toBytes(), H.toBytes(), C.toBytes(), utf8ToBytes(String(t)),
    ...points.map((P) => P.toBytes()),
    ...[ctx.contentHash, ctx.vcId, ctx.aud, ctx.nonce].map((s) => utf8ToBytes(s)),
  ];
  const framed = parts.flatMap((p) => {
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, p.length);
    return [len, p];
  });
  return ristretto255_hasher.hashToScalar(concatBytes(...framed), { DST: CHALLENGE_DST });
}

/** Cam kết GPA lúc cấp; `r` là bí mật chỉ người học (và đơn vị cấp) giữ. */
export function commitGpa(g: number): { commit: string; r: string } {
  if (!isGpa(g)) throw new Error("GPA ngoài thang 0 đến 4");
  const r = randomScalar();
  return { commit: pointHex(mul(G, BigInt(g)).add(mul(H, r))), r: scalarHex(r) };
}

/** Lập bằng chứng g ≥ t; g < t thì ném lỗi (hiệu âm không tách được thành 9 bit). */
export function proveGpaAtLeast({ g, r, t, ctx }: { g: number; r: string; t: number; ctx: GpaContext }): GpaProof {
  if (!isGpa(g) || !isGpa(t)) throw new Error("GPA hoặc mốc ngoài thang 0 đến 4");
  if (g < t) throw new Error("GPA thấp hơn mốc cần chứng minh");
  const secret = scalar(r);
  const C = mul(G, BigInt(g)).add(mul(H, secret));
  const bit = Array.from({ length: BITS }, (_, i) => ((g - t) >> i) & 1);
  const rest = Array.from({ length: BITS - 1 }, () => randomScalar());
  const rs = [mod(secret - rest.reduce((s, x, i) => s + x * (1n << BigInt(i + 1)), 0n)), ...rest];
  const work = bit.map((b, i) => {
    const c = mul(G, BigInt(b)).add(mul(H, rs[i]!));
    const P = [c, c.subtract(G)];
    const k = randomScalar(), ef = randomScalar(), zf = randomScalar();
    const real = mul(H, k), fake = mul(H, zf).subtract(mul(P[1 - b]!, ef)); // nhánh giả: chọn thử thách và đáp trước
    return { b, c, k, ef, zf, r: rs[i]!, a0: b === 0 ? real : fake, a1: b === 0 ? fake : real };
  });
  const e = challenge(C, t, [...work.map((w) => w.c), ...work.map((w) => w.a0), ...work.map((w) => w.a1)], ctx);
  return {
    v: GPA_PROOF_VERSION,
    t,
    bits: work.map((w) => {
      const eb = mod(e - w.ef), zb = mod(w.k + eb * w.r);
      return {
        c: pointHex(w.c), a0: pointHex(w.a0), a1: pointHex(w.a1),
        e0: scalarHex(w.b === 0 ? eb : w.ef), z0: scalarHex(w.b === 0 ? zb : w.zf), z1: scalarHex(w.b === 0 ? w.zf : zb),
      };
    }),
  };
}

/** Kiểm bằng chứng với cam kết, mốc và ngữ cảnh mà BÊN HỎI mong đợi. Đầu vào hỏng ⇒ false, không ném. */
export function verifyGpaAtLeast(proof: unknown, want: { commit: unknown; t: number; ctx: GpaContext }): boolean {
  try {
    const { commit, t, ctx } = want;
    if (!isGpa(t) || !exactKeys(proof, ["v", "t", "bits"]) || proof.v !== GPA_PROOF_VERSION || proof.t !== t
      || !Array.isArray(proof.bits) || proof.bits.length !== BITS) return false;
    const C = point(commit);
    const bits = (proof.bits as unknown[]).map((x) => {
      if (!exactKeys(x, ["c", "a0", "a1", "e0", "z0", "z1"])) throw new Error("bit sai dạng");
      return { c: point(x.c), a0: point(x.a0), a1: point(x.a1), e0: scalar(x.e0), z0: scalar(x.z0), z1: scalar(x.z1) };
    });
    const e = challenge(C, t, [...bits.map((b) => b.c), ...bits.map((b) => b.a0), ...bits.map((b) => b.a1)], ctx);
    let sum = Point.ZERO;
    for (const [i, b] of bits.entries()) {
      const e1 = mod(e - b.e0);
      if (!mul(H, b.z0).equals(b.a0.add(mul(b.c, b.e0)))) return false;
      if (!mul(H, b.z1).equals(b.a1.add(mul(b.c.subtract(G), e1)))) return false;
      sum = sum.add(mul(b.c, 1n << BigInt(i)));
    }
    return sum.equals(C.subtract(mul(G, BigInt(t))));
  } catch {
    return false;
  }
}

/** Giá trị mở của cam kết GPA trong bản rõ người học; văn bằng cũ hoặc bản đã gửi đi ⇒ null. */
export function openingOf(vc: Record<string, unknown>): GpaOpening | null {
  const all = vc[OPENINGS_KEY];
  const o = isObj(all) ? all[GPA_COMMIT] : undefined;
  return isObj(o) && isGpa(o.g) && typeof o.r === "string" && HEX32.test(o.r) ? { g: o.g, r: o.r } : null;
}
