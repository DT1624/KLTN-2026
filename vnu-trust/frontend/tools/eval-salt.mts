/**
 * Thí nghiệm C mở rộng (vòng 126): tấn công dò trên 4 phương án neo × 2 vị trí kẻ tấn công.
 * Chạy CHÍNH mã băm, tuần tự hoá và Merkle của giao diện (src/lib/wallet, src/lib/merkle); không cần mạng.
 *
 *   cd frontend && OUT_DIR=… RUN=1 ../tests/node_modules/.bin/tsx tools/eval-salt.mts
 *
 * Phương án: neo từng văn bằng / Merkle theo lô, mỗi loại có hoặc không có muối. Hệ thống thật CHƯA có muối:
 * ở đây muối được MÔ PHỎNG bằng một trường `vnu:salt` (16 byte ngẫu nhiên, base64url) trong credentialSubject,
 * nằm trong nội dung được băm — đúng thiết kế đề xuất ở Mục 5.3.
 * Kẻ tấn công biết mẫu văn bằng và định danh văn bằng đích (trường hợp xấu nhất), dò xếp loại × năm × điểm:
 *   - "chuỗi":     chỉ đọc chuỗi (neo từng văn bằng: giá trị băm của văn bằng; lô: gốc Merkle).
 *   - "bằng chứng": giữ bằng chứng Merkle của văn bằng đứng cạnh (bạn cùng lô / bên nhận bản trình bày),
 *                   tức có lá anh em của văn bằng đích; biến thể "không phải lá anh em" và "không biết định danh".
 * Mỗi lượt chọn ngẫu nhiên giá trị thật trong miền, nên thời gian tới khi khớp phân bố đều trên miền dò.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { writeFileSync, mkdirSync } from "node:fs";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";

const OUT = process.env.OUT_DIR ?? ".";
const RUN = Number(process.env.RUN ?? 1);
mkdirSync(OUT, { recursive: true });
const now = () => performance.now();

function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
const saltOf = () => Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url");
const classes = ["Xuat sac", "Gioi", "Kha", "Trung binh"];
const years = Array.from({ length: 11 }, (_, i) => 2020 + i);
const gpas = Array.from({ length: 401 }, (_, i) => (i / 100).toFixed(2));
const SPACE = classes.length * years.length * gpas.length;
const pick = <T,>(xs: T[]) => xs[Math.floor(Math.random() * xs.length)]!;
const randTruth = () => ({ "vnu:classification": pick(classes), "vnu:graduationYear": pick(years), "vnu:gpa": pick(gpas) });

const issuer = mkWallet("issuer");
function buildVc(holderDid: string, idx: number, subject: Record<string, unknown>, salt: boolean) {
  const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p: string) => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
    validFrom: iso(NOW - 86_400_000),
    credentialSubject: { id: holderDid, "vnu:fullName": "Nguyen Van A", "vnu:birthDate": "2004-05-17", "vnu:degree": "Cu nhan Khoa hoc May tinh",
      ...subject, ...(salt ? { "vnu:salt": saltOf() } : {}) },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
}

/** Kẻ tấn công: biết khuôn văn bằng đích (gồm định danh nếu knowsId), KHÔNG biết muối; thử cả miền. */
function attack(target: any, match: (h: string) => boolean, knowsId = true) {
  const tpl = structuredClone(target);
  delete tpl.credentialSubject["vnu:salt"];            // muối không lộ ra ngoài văn bằng
  if (!knowsId) tpl.id = `urn:uuid:${crypto.randomUUID()}`;
  const t0 = now(); let tries = 0;
  for (const c of classes) for (const y of years) for (const g of gpas) {
    tries++;
    tpl.credentialSubject["vnu:classification"] = c; tpl.credentialSubject["vnu:graduationYear"] = y; tpl.credentialSubject["vnu:gpa"] = g;
    if (match(sha3_256Hex(tpl))) return { found: true, tries, ms: now() - t0, guess: { c, y, g } };
  }
  return { found: false, tries, ms: now() - t0, guess: null };
}

const cells: any[] = [];
function record(scheme: string, salt: boolean, attacker: string, n: number | null, target: any, r: ReturnType<typeof attack>) {
  const t = target.credentialSubject;
  const correct = r.found && r.guess!.c === t["vnu:classification"] && r.guess!.y === t["vnu:graduationYear"] && r.guess!.g === t["vnu:gpa"];
  cells.push({ scheme, salt, attacker, n, found: r.found, correct, tries: r.tries, ms: r.ms });
}

const holder = mkWallet("holder");
for (const salt of [false, true]) {
  // Neo từng văn bằng: trên chuỗi có định danh + giá trị băm của văn bằng.
  const vc = buildVc(holder.did, 1, randTruth(), salt);
  const h = sha3_256Hex(vc);
  record("per-vc", salt, "chain", null, vc, attack(vc, (x) => x === h));
  // Merkle theo lô: văn bằng đích ở vị trí 0, bạn cùng lô ở vị trí 1 (lá anh em), các văn bằng khác là văn bằng thật.
  for (const n of [1, 2, 16, 256]) {
    const lot = Array.from({ length: n }, (_, i) => buildVc(mkWallet("holder").did, 100 + i, randTruth(), salt));
    const leaves = lot.map((v) => leafOf(sha3_256Hex(v)));
    const { root, proofs } = buildTree(leaves);
    record("merkle", salt, "chain", n, lot[0], attack(lot[0], (x) => leafOf(x) === root));
    if (n >= 2) {
      const sib = proofs[1]![0]!;                       // bằng chứng của văn bằng ở vị trí 1 chứa lá của vị trí 0
      record("merkle", salt, "proof-sibling", n, lot[0], attack(lot[0], (x) => leafOf(x) === sib));
    }
    if (n >= 16 && !salt) {
      // Văn bằng ở vị trí 2 không phải lá anh em của vị trí 1: bằng chứng chỉ có nút trong, không có lá của nó.
      const prf = new Set(proofs[1]!);
      record("merkle", salt, "proof-nonsibling", n, lot[2], attack(lot[2], (x) => prf.has(leafOf(x))));
      // Lá anh em nhưng kẻ tấn công không biết định danh của văn bằng đích.
      record("merkle", salt, "proof-sibling-noid", n, lot[0], attack(lot[0], (x) => leafOf(x) === proofs[1]![0]!, false));
    }
  }
}

// Chi phí phía máy khách của muối: dựng + băm một văn bằng, kích thước nội dung được băm.
function bench(iters: number, fn: () => void) {
  for (let i = 0; i < 200; i++) fn();
  const xs: number[] = [];
  for (let i = 0; i < iters; i++) { const t0 = now(); fn(); xs.push(now() - t0); }
  xs.sort((a, b) => a - b);
  return { n: iters, p50: xs[Math.floor(iters / 2)]!, p95: xs[Math.floor(iters * 0.95)]! };
}
const cost = {
  noSalt: bench(3000, () => { sha3_256Hex(buildVc(holder.did, 7, randTruth(), false)); }),
  salt: bench(3000, () => { sha3_256Hex(buildVc(holder.did, 7, randTruth(), true)); }),
  bytesNoSalt: canonicalize(buildVc(holder.did, 7, randTruth(), false)).length,
  bytesSalt: canonicalize(buildVc(holder.did, 7, randTruth(), true)).length,
  // cùng nội dung, chỉ khác có/không có muối (hai dòng trên dùng giá trị thuộc tính khác nhau nên không so được)
  bytesSame: (() => { const t = randTruth(); const v = buildVc(holder.did, 7, t, true); const w = structuredClone(v); delete (w.credentialSubject as any)["vnu:salt"];
    return { noSalt: canonicalize(w).length, salt: canonicalize(v).length }; })(),
};

const out = { run: RUN, at: new Date().toISOString(), node: process.version, space: SPACE, saltBits: 128, cells, cost };
writeFileSync(`${OUT}/salt-r${RUN}.json`, JSON.stringify(out, null, 1));
const tag = (c: any) => `${c.scheme}${c.salt ? "+muối" : ""}${c.n ? " n=" + c.n : ""} [${c.attacker}]`;
for (const c of cells) console.log(`  ${tag(c).padEnd(42)} ${c.correct ? "KHÔI PHỤC ĐÚNG" : c.found ? "khớp SAI" : "không khôi phục"} ${c.tries} lần thử, ${c.ms.toFixed(0)} ms`);
console.log(`  chi phí dựng+băm: không muối p50 ${(cost.noSalt.p50 * 1000).toFixed(1)} µs, có muối ${(cost.salt.p50 * 1000).toFixed(1)} µs; ${cost.bytesNoSalt} → ${cost.bytesSalt} byte`);
