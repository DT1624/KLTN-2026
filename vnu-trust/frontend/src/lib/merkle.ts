import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

/**
 * Cây Merkle của một lô văn bằng (gói v2, vc_anchor) và thứ tự bit của danh sách
 * trạng thái. PHẢI giống hệt `backend/src/utils/merkle.ts` và backend Go:
 *
 *   lá   = SHA3-256(0x00 || contentHash)           contentHash: 32 byte
 *   nút  = SHA3-256(0x01 || min(a,b) || max(a,b))  so sánh theo byte; cặp được sắp
 *                                                   xếp nên bằng chứng không cần bit vị trí
 *   nút lẻ ở cuối mỗi tầng được đẩy lên nguyên; cây 1 lá thì gốc = lá
 *
 * Mọi giá trị vào/ra là chuỗi hex dạng `0x` + 64 ký tự thường.
 */

const LEAF_PREFIX = Uint8Array.of(0x00);
const NODE_PREFIX = Uint8Array.of(0x01);

function sha3(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { buf.set(p, off); off += p.length; }
  return sha3_256(buf);
}

/** Hex 32 byte (có hoặc không có 0x) → byte; ném lỗi nếu sai độ dài / ký tự. */
function bytes32(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) throw new Error("Giá trị Merkle phải là 32 byte hex");
  return hexToBytes(clean);
}

const toHex = (b: Uint8Array): string => "0x" + bytesToHex(b);

/** So sánh hai chuỗi byte cùng độ dài theo thứ tự từ điển (như Buffer.compare). */
function cmp(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length; i++) {
    if (a[i]! !== b[i]!) return a[i]! < b[i]! ? -1 : 1;
  }
  return 0;
}

/** Lá của một văn bằng, từ `contentHash` (= SHA3-256 của VC tuần tự hoá tất định). */
export function leafOf(contentHash: string): string {
  return toHex(sha3(LEAF_PREFIX, bytes32(contentHash)));
}

/** Nút cha của hai nút con (thứ tự đối số không ảnh hưởng). */
export function hashPair(a: string, b: string): string {
  const x = bytes32(a);
  const y = bytes32(b);
  const [lo, hi] = cmp(x, y) <= 0 ? [x, y] : [y, x];
  return toHex(sha3(NODE_PREFIX, lo, hi));
}

/**
 * Dựng cây từ các LÁ (đã băm bằng `leafOf`). Trả gốc và bằng chứng của từng lá
 * (theo đúng thứ tự `leaves`): danh sách anh em từ tầng thấp lên cao.
 */
export function buildTree(leaves: string[]): { root: string; proofs: string[][] } {
  if (leaves.length === 0) throw new Error("Cây Merkle cần ít nhất một lá");
  const levels: string[][] = [leaves.map((l) => toHex(bytes32(l)))];
  while (levels[levels.length - 1]!.length > 1) {
    const cur = levels[levels.length - 1]!;
    const next: string[] = [];
    for (let i = 0; i < cur.length; i += 2) {
      next.push(i + 1 < cur.length ? hashPair(cur[i]!, cur[i + 1]!) : cur[i]!);
    }
    levels.push(next);
  }
  const proofs = leaves.map((_, leafIndex) => {
    const proof: string[] = [];
    let idx = leafIndex;
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const sibling = idx ^ 1;
      if (sibling < levels[lvl]!.length) proof.push(levels[lvl]![sibling]!);
      idx >>= 1;
    }
    return proof;
  });
  return { root: levels[levels.length - 1]![0]!, proofs };
}

/** Đi từ lá lên gốc theo bằng chứng và so với `root`. Đầu vào sai định dạng → false. */
export function verifyProof(leaf: string, proof: string[], root: string): boolean {
  try {
    let cur = toHex(bytes32(leaf));
    for (const p of proof) cur = hashPair(cur, p);
    return cur === toHex(bytes32(root));
  } catch {
    return false;
  }
}

/**
 * Bit thứ `i` của chuỗi bit theo thứ tự BSL: chỉ số 0 là bit TRÁI NHẤT của byte 0,
 * tức byte `i >> 3`, mặt nạ `0x80 >> (i & 7)`. Ngoài phạm vi → false.
 */
export function bitAt(bits: Uint8Array, i: number): boolean {
  if (!Number.isInteger(i) || i < 0 || (i >> 3) >= bits.length) return false;
  return (bits[i >> 3]! & (0x80 >> (i & 7))) !== 0;
}
