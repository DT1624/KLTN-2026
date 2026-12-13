// Kiem muoi cua van bang (vcBuild.buildCredential that): co muoi 128 bit trong phan bam va ky, moi van bang mot muoi,
// cap lai sinh muoi moi, khong hien tren giao dien, cay Merkle van kiem duoc, va tan cong do khong co muoi that bai.
//   cd frontend && ../tests/node_modules/.bin/tsx tests/vc-salt.ts
import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, sha3_256Hex, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf, verifyProof } from "../src/lib/merkle";
import { verifyProof as verifyDI } from "../src/lib/dataIntegrity";
import { credentialContent, disclosureDigest, stripDisclosures, type Disclosure } from "../src/lib/selectiveDisclosure";
import { buildCredential, emptyRecipient, newSalt, SALT_FIELD, SALT_BYTES } from "../src/lib/vcBuild";
import { subjectView } from "../src/lib/vcDisplay";

// buildCredential dựng địa chỉ dải bit theo location.origin của trình duyệt; giả lập cho Node.
(globalThis as any).location ??= { origin: "https://vnu-trust.test" };
let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};
function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const issuer = mkWallet("issuer"), holder = mkWallet("holder");
const form = { ...emptyRecipient(), holderAddress: holder.address, holderDid: holder.did, fullName: "Nguyen Van A", dateOfBirth: "2004-05-17",
  studentId: "22028334", major: "Khoa hoc may tinh", faculty: "Truong Dai hoc Cong nghe", year: "2026", classification: "Gioi" };
const build = (idx: number, replaces: string | null = null) => buildCredential(issuer, 1, form, idx, "", replaces);

console.log("== Muối của văn bằng");
// Trước khi dựng văn bằng: muối sai cỡ thì buildCredential ném lỗi, các ca dưới không chạy tới.
check("newSalt cho đúng 16 byte", Buffer.from(newSalt(), "base64url").length === 16);
const a = build(10), b = build(10);
const sa = a.vc[SALT_FIELD] as string, sb = b.vc[SALT_FIELD] as string;
check("văn bằng có trường muối", typeof sa === "string", String(sa));
check(`muối ${SALT_BYTES} byte, base64url 22 ký tự`, /^[A-Za-z0-9_-]{22}$/.test(sa) && Buffer.from(sa, "base64url").length === SALT_BYTES, sa);
check("cùng biểu mẫu, hai lần cấp cho hai muối khác nhau", sa !== sb);
check("cùng biểu mẫu, hai lần cấp cho giá trị băm khác nhau", a.contentHash !== b.contentHash);
const salts = new Set(Array.from({ length: 2000 }, () => newSalt()));
check("2.000 muối liên tiếp không trùng", salts.size === 2000, String(salts.size));

const plain = credentialContent(a.vc);
check("giá trị băm nội dung tính trên văn bằng có muối", sha3_256Hex(plain) === a.contentHash);
const noSalt = { ...plain }; delete (noSalt as any)[SALT_FIELD];
check("bỏ muối thì giá trị băm đổi (muối nằm trong phần băm)", sha3_256Hex(noSalt) !== a.contentHash);
check("chữ ký Data Integrity của đơn vị cấp vẫn đạt",
  (await verifyDI(stripDisclosures(a.vc), issuer.publicKeyHex, { purpose: "assertionMethod", controllerDid: issuer.did })).ok === true);
const tampered = structuredClone(a.vc); tampered[SALT_FIELD] = newSalt();
check("đổi muối thì chữ ký không còn khớp (muối nằm trong phần ký)",
  (await verifyDI(stripDisclosures(tampered), issuer.publicKeyHex, { purpose: "assertionMethod", controllerDid: issuer.did })).ok !== true);

const r = build(11, String(a.vc.id));
check("cấp lại sinh muối mới", r.vc[SALT_FIELD] !== sa && r.vc["vnu:replaces"] === a.vc.id);

const view = subjectView(a.vc);
check("giao diện không hiển thị muối", !view.rows.some((x) => x.key === SALT_FIELD || x.value === sa));

console.log("== Lô 64 văn bằng, độ dài thật, nguồn ngẫu nhiên, phạm vi ký");
{
  const N = 64;
  const batch = Array.from({ length: N }, (_, i) => build(100 + i));
  const bs = batch.map((x) => x.vc[SALT_FIELD] as string);
  check("lô 64 văn bằng: 64 muối đôi một khác nhau", new Set(bs).size === N, String(new Set(bs).size));
  check("lô 64 văn bằng: 64 giá trị băm đôi một khác nhau", new Set(batch.map((x) => x.contentHash)).size === N);
  const lens = bs.map((x) => Buffer.from(x, "base64url").length);
  check(`mọi muối giải base64url ra đúng ${SALT_BYTES} byte (không chỉ 22 ký tự)`, SALT_BYTES === 16 && lens.every((l) => l === 16), JSON.stringify([...new Set(lens)]));
  check("mọi muối là base64url chuẩn (mã hoá lại ra đúng chuỗi, không đệm)", bs.every((x) => Buffer.from(x, "base64url").toString("base64url") === x));
  const one = batch[0]!;
  check("muối trong bản vc trả về (đã có proof) là muối đã tính vào băm", credentialContent(one.vc)[SALT_FIELD] === one.vc[SALT_FIELD] && typeof one.vc[SALT_FIELD] === "string");
  check("contentHash == sha3_256Hex(credentialContent(vc trả về)) cho cả 64 văn bằng", batch.every((x) => sha3_256Hex(credentialContent(x.vc)) === x.contentHash));
  check("chữ ký DI đạt cho cả 64 văn bằng (muối nằm trong phần ký)",
    (await Promise.all(batch.map((x) => verifyDI(stripDisclosures(x.vc), issuer.publicKeyHex, { purpose: "assertionMethod", controllerDid: issuer.did })))).every((x) => x.ok === true));

  // newSalt phải lấy từ crypto.getRandomValues, mỗi lần một Uint8Array đúng 16 byte.
  const orig = globalThis.crypto.getRandomValues, real = orig.bind(globalThis.crypto);
  const seen: number[] = []; let typed = true;
  (globalThis.crypto as any).getRandomValues = (arr: any) => { seen.push(arr.length); if (!(arr instanceof Uint8Array)) typed = false; return real(arr); };
  try { newSalt(); newSalt(); } finally { (globalThis.crypto as any).getRandomValues = orig; }
  check("newSalt gọi crypto.getRandomValues đúng 1 lần mỗi muối, với Uint8Array 16 byte", seen.length === 2 && seen.every((l) => l === SALT_BYTES) && typed && SALT_BYTES === 16, JSON.stringify(seen));
  check("đã khôi phục crypto.getRandomValues", globalThis.crypto.getRandomValues === orig);
}

console.log("== Cây Merkle với văn bằng có muối");
const lot = [build(20), build(21), build(22), build(23)];
const leaves = lot.map((x) => leafOf(x.contentHash));
const { root, proofs } = buildTree(leaves);
check("bằng chứng Merkle của mọi văn bằng trong lô dẫn tới gốc", lot.every((x, i) => verifyProof(leafOf(sha3_256Hex(credentialContent(x.vc))), proofs[i]!, root)));

console.log("== Tấn công dò không có muối");
// Kẻ biết toàn bộ khung văn bằng đích (kể cả danh sách băm thuộc tính) và giữ lá anh em (bằng chứng của vị trí 1).
const target = credentialContent(lot[0]!.vc) as any; const sib = proofs[1]![0]!;
const guessTpl = structuredClone(target); delete guessTpl[SALT_FIELD];
check("bên giữ lá anh em không khôi phục được văn bằng đứng cạnh khi thiếu muối", leafOf(sha3_256Hex(guessTpl)) !== sib);
guessTpl[SALT_FIELD] = target[SALT_FIELD];
check("đối chứng: có đúng muối thì phép so khớp (bộ dò đúng)", leafOf(sha3_256Hex(guessTpl)) === sib);
// Dò xếp loại từ băm thuộc tính: bên nhận bản chia sẻ thấy mọi băm, chỉ không có muối của mục bị giấu.
const digests = target.credentialSubject["vnu:sd"].digests as string[];
const real = (lot[0]!.vc["vnu:disclosures"] as Disclosure[]).find((d) => d[1] === "vnu:classification")!;
const otherSalts = (lot[0]!.vc["vnu:disclosures"] as Disclosure[]).filter((d) => d !== real).map((d) => d[0]);
const tries = ["Xuat sac", "Gioi", "Kha", "Trung binh"].flatMap((c) => [target[SALT_FIELD], ...otherSalts].map((x) => disclosureDigest([x, "vnu:classification", c])));
check("muối của văn bằng và của thuộc tính khác không giúp dò xếp loại bị giấu", !tries.some((x) => digests.includes(x)));
check("đối chứng: đúng muối của mục thì dò ra xếp loại (bộ dò đúng)", digests.includes(disclosureDigest([real[0], "vnu:classification", "Gioi"])));
const one = build(30); const oneRoot = buildTree([leafOf(one.contentHash)]).root;
const g1 = structuredClone(credentialContent(one.vc)) as any; delete g1[SALT_FIELD];
check("lô một văn bằng: kẻ đọc chuỗi không khôi phục được khi thiếu muối", leafOf(sha3_256Hex(g1)) !== oneRoot);

console.log("== Vector chéo ngôn ngữ (muối cố định; Go đọc cùng tệp ở internal/handlers/vcsalt_test.go)");
{
  const fx = JSON.parse(readFileSync(new URL("./fixtures/vc-salt-vector.json", import.meta.url), "utf8"));
  const h = sha3_256Hex(credentialContent(fx.signed));
  check("TS: contentHash của tài liệu có muối cố định == vector (Python hashlib)", h === fx.contentHash && fx.doc[SALT_FIELD] === fx.signed[SALT_FIELD], h);
  check("TS: lá Merkle == vector", leafOf(h) === fx.leaf);
  const d2 = structuredClone(fx.doc); d2[SALT_FIELD] = "AAECAwQFBgcICQoLDA0ODg";
  check("TS: đổi một ký tự muối thì băm đổi", sha3_256Hex(d2) !== fx.contentHash);
}

console.log(`\nmuối văn bằng: ${pass}/${pass + fail} đạt`);
process.exit(fail ? 1 : 0);
