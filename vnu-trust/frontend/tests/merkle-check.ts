// Doi chieu cay Merkle + thu tu bit cua GIAO DIEN (src/lib/merkle.ts) voi mot cai dat THAM CHIEU doc lap
// viet ngay trong tep nay (goi thang sha3_256 cua @noble voi tien to 0x00 / 0x01) - de khong tu so minh voi minh.
// Backend Go doi chieu voi CUNG vector co dinh (backend-go/internal/merkle/merkle_test.go).
//
//   ../tests/node_modules/.bin/tsx tests/merkle-check.ts
//   ../tests/node_modules/.bin/tsx tests/merkle-check.ts --write-fixtures   # ghi lai vector cho Go test
//   MERKLE_FE=<duong dan ban sao> ...   # chi dung cho kiem thu dot bien (merkle-check phai do khi ban sao bi hong)
//
// Vector co dinh o tests/fixtures/merkle-vectors.json do CAI DAT THAM CHIEU sinh ra
// (khong phai tu frontend hay backend); kiem tra chay phai khop tung byte voi tep do.
import { readFileSync, writeFileSync } from "node:fs";
import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

const FE = process.env.MERKLE_FE ?? "../src/lib/merkle";
const fe = await import(FE);

const rows: { name: string; ok: boolean }[] = [];
const check = (name: string, ok: boolean, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};

// ---------- Cai dat tham chieu doc lap ----------
const cat = (...p: Uint8Array[]) => Uint8Array.from(p.flatMap((x) => [...x]));
const H = (b: Uint8Array) => "0x" + bytesToHex(b);
const B = (h: string) => hexToBytes(h.slice(2));
const refLeaf = (contentHash: string) => H(sha3_256(cat(Uint8Array.of(0x00), B(contentHash))));
const lt = (x: Uint8Array, y: Uint8Array) => {
  for (let i = 0; i < 32; i++) if (x[i] !== y[i]) return x[i]! < y[i]!;
  return false;
};
const refPair = (a: string, b: string) => {
  const x = B(a), y = B(b);
  const [lo, hi] = lt(y, x) ? [y, x] : [x, y];
  return H(sha3_256(cat(Uint8Array.of(0x01), lo, hi)));
};
// De quy: cay tren mang lá; nut le o cuoi tang duoc day len nguyen.
function refRoot(level: string[]): string {
  if (level.length === 1) return level[0]!;
  const next: string[] = [];
  for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? refPair(level[i]!, level[i + 1]!) : level[i]!);
  return refRoot(next);
}
// Proof cua la thu k: voi moi tang, anh em (neu co) roi chuyen len tang tren.
function refProof(level: string[], k: number): string[] {
  if (level.length === 1) return [];
  const sib = k % 2 === 0 ? k + 1 : k - 1;
  const next: string[] = [];
  for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? refPair(level[i]!, level[i + 1]!) : level[i]!);
  return [...(sib < level.length ? [level[sib]!] : []), ...refProof(next, k >> 1)];
}
const contentHash = (i: number) => H(sha3_256(new TextEncoder().encode(`vnu-merkle-vector:${i}`)));

// ---------- 1. Lá và nút: vector co dinh tu phep bam doc lap ----------
console.log("\n=== Lá và nút (đối chiếu phép băm trực tiếp) ===");
const ch0 = contentHash(0), ch1 = contentHash(1);
const l0 = refLeaf(ch0), l1 = refLeaf(ch1);
check("leafOf giao diện = sha3_256(0x00||hash)", fe.leafOf(ch0) === l0, l0.slice(0, 18) + "...");
check("hashPair giao diện = sha3_256(0x01||min||max)", fe.hashPair(l0, l1) === refPair(l0, l1));
check("hashPair không phụ thuộc thứ tự đối số",
  fe.hashPair(l0, l1) === fe.hashPair(l1, l0));
check("tiền tố lá khác tiền tố nút (không lẫn miền)", refLeaf(ch0) !== H(sha3_256(cat(Uint8Array.of(0x01), B(ch0)))));

// ---------- 2. Cây với nhiều cỡ ----------
console.log("\n=== Cây Merkle: giao diện = tham chiếu ===");
const fixtures: Record<string, { leaves: string[]; root: string; proofs: string[][] }> = {};
for (const n of [1, 2, 3, 5, 8, 256]) {
  const hashes = Array.from({ length: n }, (_, i) => contentHash(i));
  const leaves = hashes.map(refLeaf);
  const root = refRoot(leaves);
  const proofs = leaves.map((_, k) => refProof(leaves, k));
  fixtures[String(n)] = { leaves, root, proofs };
  const f = fe.buildTree(leaves);
  check(`n=${n}: root giao diện = tham chiếu`, f.root === root);
  check(`n=${n}: proof giao diện = tham chiếu (mọi lá)`, JSON.stringify(f.proofs) === JSON.stringify(proofs));
  if (n === 1) check("n=1: gốc = lá, proof rỗng", f.root === leaves[0] && f.proofs[0]!.length === 0);
  let allOk = true;
  for (let k = 0; k < n; k++) {
    allOk &&= fe.verifyProof(leaves[k]!, proofs[k]!, root);
  }
  check(`n=${n}: verifyProof đúng cho mọi lá (proof tham chiếu)`, allOk);
}

// ---------- 3. Sai 1 byte thì phải sai ----------
console.log("\n=== Đổi 1 byte thì verifyProof phải false ===");
const flip = (h: string, byte: number) => {
  const b = B(h); b[byte] = b[byte]! ^ 0x01; return H(b);
};
{
  const { leaves, root, proofs } = fixtures["8"]!;
  const k = 5;
  for (const [label, verify] of [["giao diện", fe.verifyProof]] as const) {
    check(`${label}: đúng thì true`, verify(leaves[k]!, proofs[k]!, root) === true);
    check(`${label}: đổi 1 byte lá -> false`, verify(flip(leaves[k]!, 0), proofs[k]!, root) === false);
    check(`${label}: đổi 1 byte cuối lá -> false`, verify(flip(leaves[k]!, 31), proofs[k]!, root) === false);
    check(`${label}: đổi 1 byte proof -> false`, verify(leaves[k]!, proofs[k]!.map((p, i) => (i === 1 ? flip(p, 7) : p)), root) === false);
    check(`${label}: đổi 1 byte root -> false`, verify(leaves[k]!, proofs[k]!, flip(root, 16)) === false);
    check(`${label}: lá của vị trí khác với proof này -> false`, verify(leaves[k + 1]!, proofs[k]!, root) === false);
    check(`${label}: thiếu 1 phần tử proof -> false`, verify(leaves[k]!, proofs[k]!.slice(1), root) === false);
    check(`${label}: định dạng sai (ngắn / không hex) -> false, không ném lỗi`,
      verify("0x12", proofs[k]!, root) === false && verify(leaves[k]!, ["0xzz"], root) === false);
  }
}

// ---------- 4. bitAt theo BSL ----------
console.log("\n=== bitAt theo thứ tự BSL ===");
{
  const bits = new Uint8Array(16384);
  const set = (i: number) => { bits[i >> 3] = bits[i >> 3]! | (0x80 >> (i & 7)); };
  const setIdx = [0, 7, 8, 16383 * 8 + 7];
  setIdx.forEach(set);
  for (const [label, bitAt] of [["giao diện", fe.bitAt]] as const) {
    check(`${label}: bit 0 = bit TRÁI NHẤT của byte 0 (0x80)`, bits[0] === (0x80 | 0x01) && bitAt(bits, 0) === true);
    check(`${label}: bit 7 = bit phải nhất của byte 0 (0x01)`, bitAt(bits, 7) === true);
    check(`${label}: bit 8 = byte 1, mặt nạ 0x80`, bits[1] === 0x80 && bitAt(bits, 8) === true);
    check(`${label}: bit 131071 = byte 16383, mặt nạ 0x01`, bits[16383] === 0x01 && bitAt(bits, 16383 * 8 + 7) === true);
    check(`${label}: bit chưa đặt = false (1, 6, 9, 131070)`,
      [1, 6, 9, 131070].every((i) => bitAt(bits, i) === false));
    check(`${label}: ngoài phạm vi / âm / không nguyên = false`,
      bitAt(bits, 131072) === false && bitAt(bits, -1) === false && bitAt(bits, 1.5) === false);
  }
  // Doi chieu doc lap: mat na tinh tay tu dinh nghia W3C (bit 0 = MSB).
  const mask = (i: number) => 1 << (7 - (i % 8));
  check("mặt nạ tham chiếu: bit 0 -> 0x80, bit 7 -> 0x01, bit 8 -> 0x80",
    mask(0) === 0x80 && mask(7) === 0x01 && mask(8) === 0x80);
}

// ---------- 5. Vector co dinh cho Go ----------
console.log("\n=== Vector cố định (frontend/tests/fixtures/merkle-vectors.json) ===");
const vectorFile = new URL("./fixtures/merkle-vectors.json", import.meta.url);
const out = {
  note: "Sinh boi cai dat tham chieu doc lap trong merkle-check.ts (sha3_256 truc tiep, tien to 0x00/0x01); contentHash_i = sha3_256('vnu-merkle-vector:'+i)",
  leaf: { contentHash: ch0, leaf: l0 },
  pair: { a: l0, b: l1, node: refPair(l0, l1) },
  trees: Object.fromEntries(Object.entries(fixtures).map(([n, f]) => [n, {
    contentHashes: Array.from({ length: Number(n) }, (_, i) => contentHash(i)), ...f,
  }])),
  bits: { byteLength: 16384, set: [0, 7, 8, 16383 * 8 + 7], unset: [1, 6, 9, 131070], outOfRange: [131072, -1] },
};
if (process.argv.includes("--write-fixtures")) {
  writeFileSync(vectorFile, JSON.stringify(out, null, 1) + "\n");
  console.log("  đã ghi " + vectorFile.pathname);
}
const onDisk = JSON.parse(readFileSync(vectorFile, "utf8"));
check("tệp vector khớp tính lại từ cài đặt tham chiếu", JSON.stringify(onDisk) === JSON.stringify(out));
check("giao diện tái tạo đúng vector đã lưu (root từng cỡ)",
  Object.entries(onDisk.trees as Record<string, { leaves: string[]; root: string }>)
    .every(([, t]) => fe.buildTree(t.leaves).root === t.root));

// ---------- So la LE: vector sinh bang Python hashlib.sha3_256 (fixtures/gen-merkle-odd.py) ----------
// Nguon ky vong DOC LAP: hashlib (khong phai @noble, khong phai Go, khong phai tham chieu TS o tren).
// Quy tac: nut le cuoi tang duoc day len NGUYEN (khong nhan doi la cuoi).
{
  const odd = JSON.parse(readFileSync(new URL("./fixtures/merkle-odd-vectors.json", import.meta.url), "utf8")) as {
    contentHashes: string[]; leaves: string[]; root3: string; root5: string; root3_with_last_duplicated: string;
    proofLengths: Record<string, number[]>;
  };
  check("le: leafOf(contentHash) = la cua Python hashlib (5 la)", odd.contentHashes.every((c, i) => fe.leafOf(c) === odd.leaves[i]));
  const t3 = fe.buildTree(odd.leaves.slice(0, 3));
  const t5 = fe.buildTree(odd.leaves);
  check("le: goc n=3 = n(n(l1,l2),l3) cua Python", t3.root === odd.root3, t3.root);
  check("le: goc n=5 = n(n(n(l1,l2),n(l3,l4)),l5) cua Python", t5.root === odd.root5, t5.root);
  const dup = fe.buildTree([...odd.leaves.slice(0, 3), odd.leaves[2]!]);
  check("le: root([l1,l2,l3]) != root([l1,l2,l3,l3]) (khong nhan doi la cuoi)", t3.root !== dup.root);
  check("le: root([l1,l2,l3,l3]) = vector Python (n=4 voi la lap)", dup.root === odd.root3_with_last_duplicated);
  check("le: do dai bang chung n=3 = [2,2,1]", JSON.stringify(t3.proofs.map((p) => p.length)) === JSON.stringify(odd.proofLengths["3"]),
    JSON.stringify(t3.proofs.map((p) => p.length)));
  check("le: do dai bang chung n=5 = [3,3,3,3,1]", JSON.stringify(t5.proofs.map((p) => p.length)) === JSON.stringify(odd.proofLengths["5"]),
    JSON.stringify(t5.proofs.map((p) => p.length)));
  check("le: verifyProof dat voi moi la n=3", odd.leaves.slice(0, 3).every((l, i) => fe.verifyProof(l, t3.proofs[i]!, t3.root)));
  check("le: verifyProof dat voi moi la n=5", odd.leaves.every((l, i) => fe.verifyProof(l, t5.proofs[i]!, t5.root)));
  for (const [n, t] of [[3, t3], [5, t5]] as const) {
    const last = odd.leaves[n - 1]!;
    const pr = t.proofs[n - 1]!;
    const bad = [...pr];
    const b = hexToBytes(bad[0]!.slice(2)); b[0]! ^= 1; bad[0] = "0x" + bytesToHex(b);
    check(`le: n=${n} sua 1 byte bang chung cua la cuoi => khong dat`, !fe.verifyProof(last, bad, t.root) && fe.verifyProof(last, pr, t.root));
  }
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS  — ${failed.length ? failed.length + " FAIL" : "Merkle giao diện = tham chiếu độc lập (Go đối chiếu cùng vector)"}`);
process.exit(failed.length ? 1 : 0);
