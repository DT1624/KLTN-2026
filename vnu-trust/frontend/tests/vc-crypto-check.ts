// Kiểm lớp mã hoá văn bằng (src/lib/vcCrypto.ts) — chạy CHÍNH mã giao diện dùng.
//
//   ../tests/node_modules/.bin/tsx tests/vc-crypto-check.ts
//
// Yêu cầu P3 phải chứng minh: có CID (bản mã) mà không có khoá thì KHÔNG đọc được;
// holder đọc được; người xác minh qua liên kết đọc được; sửa bản mã thì phát hiện.
// Phần "bước 7 vẫn bắt được nội dung bị sửa" nằm ở tests/api/tamper-check.mjs.
import { ed25519, x25519, edwardsToMontgomeryPriv, edwardsToMontgomeryPub } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import {
  encryptCredential, decryptCredential, checkCredential, encryptShare, decryptShare, envelopeAad, inboxTagOf,
  x25519PubFromEd25519, type VcEnvelope,
} from "../src/lib/vcCrypto";
import { sha3_256Hex, canonicalize } from "../src/lib/wallet";

const rows: { name: string; ok: boolean }[] = [];
const check = (name: string, ok: boolean, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  → " + detail : ""}`);
};
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const wallet = () => {
  const privateKey = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(privateKey);
  return { privateKey, publicKeyHex: hex(pub), address: hex(sha3_256(new Uint8Array([...pub, 0]))) };
};
// Dac ta doi 17/11: vcIdHash = SHA3-256 THO cua vcId (byte UTF-8), khop backend Go
// (vc.service.ts:73, credential.go:214). Ham cu sha3_256Hex(vcId) bam chuoi JSON co dau nhay
// nen may chu bao 400 "Hash cua vcId khong khop". Dung ham giao dien that neu da co,
// con khong thi dung ham tho cuc bo de cac phep ben duoi van kiem dung dieu cu (AAD).
const rawVcIdHash = (v: string) => "0x" + Buffer.from(sha3_256(new TextEncoder().encode(v))).toString("hex");
let uiVcIdHash: ((v: string) => string) | null = null;
let uiVcIdMissing = "";
try { uiVcIdHash = (await import("../src/lib/vcid")).vcIdHash; } catch (e) { uiVcIdMissing = String(e); }
const vcIdHashOf = uiVcIdHash ?? rawVcIdHash;
const throws = async (f: () => Promise<unknown>) => { try { await f(); return false; } catch { return true; } };

console.log("\n=== Quy ước băm vcId khớp máy chủ ===");
{
  const { createHash } = await import("node:crypto");
  const vectors: [string, string][] = [
    ["urn:uuid:00000000-0000-4000-8000-000000000000", "0xf618bc0a0c3e9391cd60c27430da73a3cd434ff1cce8685ff4dca1a3907519f3"],
    ["x", "0x741efa311f97686956946758e0d95f70f11ff2da4f2feb7c54314f44134ac49f"],
  ];
  for (const [v, want] of vectors) {
    check(`Vector độc lập (@noble = node:crypto) cho "${v.slice(0, 20)}"`,
      rawVcIdHash(v) === want && "0x" + createHash("sha3-256").update(v).digest("hex") === want);
    check(`Hàm cũ sha3_256Hex("${v.slice(0, 20)}") KHÁC vector (băm chuỗi JSON có nháy → máy chủ 400)`, sha3_256Hex(v) !== want);
    check(`Hàm giao diện thật vcIdHash("${v.slice(0, 20)}") = vector`,
      uiVcIdHash !== null && uiVcIdHash(v) === want,
      uiVcIdHash ? "" : "chưa có src/lib/vcid.ts — giao diện vẫn băm vcId bằng sha3_256Hex (có nháy)");
  }
}

console.log("\n=== Dẫn khoá X25519 từ khoá Ed25519 của ví ===");
let same = true;
for (let i = 0; i < 5; i++) {
  const w = wallet();
  same &&= hex(x25519.getPublicKey(edwardsToMontgomeryPriv(w.privateKey))) === hex(edwardsToMontgomeryPub(w.publicKeyHex.slice(2)));
}
check("Khoá công khai X25519 dẫn từ khoá riêng = dẫn từ khoá công khai (5 ví ngẫu nhiên)", same);

// Vector DOC LAP: RFC 8032 muc 7.1 TEST 1. Ky vong tinh bang node:crypto (khong dung @noble):
//   khoa rieng X25519 = sha512(seed)[0:32] ke (b[0]&=248; b[31]&=127; b[31]|=64) (RFC 7748 muc 5 / RFC 8032 muc 5.1.5)
//   khoa cong khai X25519 = node:crypto createPublicKey tu PKCS8 (tien to 302e020100300506032b656e04220420 + 32 byte).
{
  const { createHash, createPrivateKey, createPublicKey } = await import("node:crypto");
  const seedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
  const edPubHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
  const seed = Buffer.from(seedHex, "hex");
  check("RFC 8032 TEST 1: khoa cong khai Ed25519 tu seed = d75a9801...", Buffer.from(ed25519.getPublicKey(seed)).toString("hex") === edPubHex);
  const clamped = Buffer.from(createHash("sha512").update(seed).digest().subarray(0, 32));
  clamped[0] &= 248; clamped[31] &= 127; clamped[31] |= 64;
  const der = Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), clamped]);
  const nodePub = Buffer.from(createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" }))
    .export({ format: "jwk" }).x as string, "base64url");
  check("edwardsToMontgomeryPriv(seed) = sha512(seed)[0:32] da ke (node:crypto)",
    Buffer.from(edwardsToMontgomeryPriv(seed)).toString("hex") === clamped.toString("hex"));
  check("edwardsToMontgomeryPub(pub) = khoa cong khai X25519 cua node:crypto",
    Buffer.from(edwardsToMontgomeryPub(edPubHex)).toString("hex") === nodePub.toString("hex"), nodePub.toString("hex"));
  check("x25519PubFromEd25519 (ham giao dien) = khoa cong khai node:crypto",
    Buffer.from(x25519PubFromEd25519(edPubHex)).toString("hex") === nodePub.toString("hex"));
  check("x25519.getPublicKey(khoa rieng da dan) = khoa cong khai node:crypto",
    Buffer.from(x25519.getPublicKey(edwardsToMontgomeryPriv(seed))).toString("hex") === nodePub.toString("hex"));
}

console.log("\n=== Phong bì văn bằng ===");
const issuer = wallet(), holder = wallet(), stranger = wallet();
const vcId = `urn:uuid:${crypto.randomUUID()}`;
const vcIdHash = vcIdHashOf(vcId);
const STATUS_IDX = 4097; // chi so bit trong danh sach trang thai (goi v2)
const vc = {
  "@context": ["https://www.w3.org/2018/credentials/v1"], id: vcId, type: ["VerifiableCredential"],
  issuer: `did:vnu:${issuer.address}`, issuanceDate: new Date().toISOString(),
  credentialStatus: ["revocation", "suspension"].map((purpose) => ({
    id: `https://vnu.example/api/status/${issuer.address}/${purpose}#${STATUS_IDX}`, type: "BitstringStatusListEntry",
    statusPurpose: purpose, statusListIndex: String(STATUS_IDX),
    statusListCredential: `https://vnu.example/api/status/${issuer.address}/${purpose}`,
  })),
  credentialSubject: { id: `did:vnu:${holder.address}`, "vnu:studentId": "22028334", "vnu:degreeName": "Cử nhân Công nghệ thông tin", "vnu:gpa": "3.42" },
};
const contentHash = sha3_256Hex(vc);
const env = await encryptCredential(vc, vcIdHash, [
  { address: holder.address, role: "holder", ed25519PubHex: holder.publicKeyHex },
  { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
]);
const raw = JSON.stringify(env);
check("Phong bì (thứ nằm trên IPFS) KHÔNG chứa bản rõ: mã SV, tên văn bằng, điểm, DID",
  !raw.includes("22028334") && !raw.includes("Công nghệ") && !raw.includes("3.42") && !raw.includes("did:vnu"));
check("Phong bì chỉ có các trường đã đặc tả", Object.keys(env).sort().join(",") === "aad,alg,ct,iv,recipients,v"
  && env.recipients.every((r) => Object.keys(r).sort().join(",") === "epk,iv,kid,role,wk"));
check("aad gắn phong bì với đúng văn bằng", env.aad === envelopeAad(vcIdHash));

const byHolder = await decryptCredential(env, holder);
check("Holder giải mã được, đúng từng trường", canonicalize(byHolder) === canonicalize(vc));
check("Hash bản rõ sau giải mã = content_hash neo trên chuỗi (bước 7 giữ nguyên)", sha3_256Hex(byHolder) === contentHash);
check("Issuer giải mã được (để cấp lại / đối soát)", sha3_256Hex(await decryptCredential(env, issuer)) === contentHash);
check("Người KHÔNG phải người nhận (có CID, không có khoá) → không đọc được", await throws(() => decryptCredential(env, stranger)));
// Kẻ có bản mã giả làm người nhận bằng cách sửa kid thành địa chỉ của mình: khoá bọc
// được dẫn theo kid nên không mở được.
const forged: VcEnvelope = { ...env, recipients: env.recipients.map((r) => (r.role === "holder" ? { ...r, kid: stranger.address } : r)) };
check("Sửa kid thành địa chỉ của mình → vẫn không đọc được", await throws(() => decryptCredential(forged, stranger)));

const flip = (b64s: string) => { const b = Buffer.from(b64s, "base64"); b[b.length - 1] ^= 1; return b.toString("base64"); };
check("Sửa 1 bit bản mã → GCM phát hiện", await throws(() => decryptCredential({ ...env, ct: flip(env.ct) }, holder)));
check("Sửa khoá bọc của holder → phát hiện", await throws(() => decryptCredential(
  { ...env, recipients: env.recipients.map((r) => (r.role === "holder" ? { ...r, wk: flip(r.wk) } : r)) }, holder)));
check("Đổi aad (ghép phong bì sang văn bằng khác) → phát hiện", await throws(() => decryptCredential({ ...env, aad: envelopeAad(vcIdHashOf("urn:uuid:khac")) }, holder)));

{
  // Niem phong hai lan cung van bang, cung nguoi nhan: iv noi dung, epk va iv boc khoa PHAI khac (khong tai dung nonce).
  const rcp = [
    { address: holder.address, role: "holder" as const, ed25519PubHex: holder.publicKeyHex },
    { address: issuer.address, role: "issuer" as const, ed25519PubHex: issuer.publicKeyHex },
  ];
  const e2 = await encryptCredential(vc, vcIdHash, rcp);
  check("Niem phong lai cung van bang: iv noi dung khac nhau", e2.iv !== env.iv);
  check("Niem phong lai: epk cua tung nguoi nhan khac nhau", env.recipients.every((r, i) => r.epk !== e2.recipients[i]!.epk));
  check("Niem phong lai: iv boc khoa (wiv) cua tung nguoi nhan khac nhau", env.recipients.every((r, i) => r.iv !== e2.recipients[i]!.iv));
  check("Niem phong lai: ban ma khac nhau", e2.ct !== env.ct);
  check("Niem phong lai: ban moi van giai ma dung", sha3_256Hex(await decryptCredential(e2, holder)) === contentHash);
}

console.log("\n=== Ví holder tự kiểm sau khi giải mã (thay phép kiểm hash máy chủ không còn làm được) ===");
const exp = { vcId, contentHash, holderDid: `did:vnu:${holder.address}`, vcIdHash };
check("Văn bằng đúng → không có vấn đề nào", checkCredential(byHolder, exp, env).length === 0);
const bad = { ...byHolder, credentialSubject: { ...(byHolder.credentialSubject as object), "vnu:gpa": "4.00" } };
check("Issuer neo hash A nhưng gửi nội dung B → ví báo lệch hash", checkCredential(bad, exp).some((p) => p.includes("Hash")));
// 121: VC mới mang proof nhúng (Data Integrity); contentHash neo trên chuỗi tính trên VC BỎ proof, nên ví không được báo lệch.
{
  const withProof = { ...byHolder, proof: { type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022", proofValue: "zabc" } };
  check("VC có proof nhúng: hash tính trên VC bỏ proof → không báo lệch hash", !checkCredential(withProof, exp).some((p) => p.includes("Hash")));
}
check("Văn bằng cấp cho DID khác → ví báo", checkCredential(byHolder, { ...exp, holderDid: "did:vnu:0x0000000000000000000000000000000000000000000000000000000000000001" }).length > 0);

// Gói v2: chỉ số bit nằm TRONG nội dung đã ký; ví đối chiếu với status_index mà máy chủ trả (statusIndex).
const expV2 = { ...exp, statusIndex: STATUS_IDX };
check("v2: statusIndex khớp mọi mục credentialStatus → không có vấn đề", checkCredential(byHolder, expV2, env).length === 0);
const wrongIdx = checkCredential(byHolder, { ...expV2, statusIndex: STATUS_IDX + 1 });
check("v2: máy chủ báo chỉ số khác (lệch 1) → ví báo đúng lỗi chỉ số trạng thái (không phải lỗi khác)",
  wrongIdx.length === 1 && wrongIdx[0]!.includes("Chỉ số trạng thái"), wrongIdx.join(" | "));
const { credentialStatus: _cs, ...noStatus } = byHolder;
const missing = checkCredential(noStatus, expV2);
check("v2: nội dung không có credentialStatus mà máy chủ có chỉ số → ví báo chỉ số trạng thái",
  missing.some((p) => p.includes("Chỉ số trạng thái")), missing.join(" | "));
const oneBad = { ...byHolder, credentialStatus: [(byHolder.credentialStatus as object[])[0], { ...(byHolder.credentialStatus as object[])[1], statusListIndex: "4098" }] };
check("v2: một trong hai mục credentialStatus lệch chỉ số → ví báo",
  checkCredential(oneBad, expV2).some((p) => p.includes("Chỉ số trạng thái")));
check("v2: không truyền statusIndex (null) → không kiểm chỉ số (tương thích)",
  !checkCredential(byHolder, { ...exp, statusIndex: null }).some((p) => p.includes("Chỉ số trạng thái")));
const wrongAad = checkCredential(byHolder, { ...expV2, vcIdHash: vcIdHashOf("urn:uuid:khac") }, env);
check("v2: phong bì có aad của văn bằng khác → ví báo 'không gắn với văn bằng này'",
  wrongAad.some((p) => p.includes("không gắn với văn bằng")), wrongAad.join(" | "));

console.log("\n=== Phong bì khớp mẫu mà backend Go kiểm (fixtures/envelope-sample.json) ===");
// Backend Go (internal/handlers/envelope_test.go, TestAssertEnvelope_FrontendFixture) chạy assertEnvelope trên
// tệp mẫu này: chấp nhận bản đúng, từ chối aad sai và trường lạ. Ở đây kiểm phong bì giao diện dựng lúc chạy có
// CÙNG hình dạng với tệp mẫu (khoá, vai trò, độ dài byte), nên đổi định dạng ở giao diện mà quên ghi lại mẫu thì đỏ.
//   ../tests/node_modules/.bin/tsx tests/vc-crypto-check.ts --write-fixtures   # ghi lại mẫu (rồi chạy go test)
{
  const { createHash } = await import("node:crypto");
  const { readFileSync, writeFileSync, existsSync } = await import("node:fs");
  // aad = "vnu-vc:" + "0x" + sha3_256(vcId UTF-8 thô): tính ĐỘC LẬP bằng node:crypto, không qua hàm giao diện.
  const serverHash = "0x" + createHash("sha3-256").update(Buffer.from(vcId, "utf8")).digest("hex");
  check("aad phong bì giao diện = 'vnu-vc:' + sha3_256(vcId thô) tính bằng node:crypto", env.aad === `vnu-vc:${serverHash}`);
  const file = new URL("./fixtures/envelope-sample.json", import.meta.url);
  const sample = { vcId, vcIdHash: serverHash, issuer: issuer.address, inboxTag: inboxTagOf(env, holder), envelope: env };
  if (process.argv.includes("--write-fixtures")) { writeFileSync(file, JSON.stringify(sample, null, 2) + "\n"); console.log("  đã ghi " + file.pathname); }
  const b64len = (x: unknown) => (typeof x === "string" ? Buffer.from(x, "base64").length : -1);
  const shapeOf = (e: VcEnvelope) => JSON.stringify({
    keys: Object.keys(e).sort(), v: e.v, alg: e.alg, iv: b64len(e.iv), aadPrefix: String(e.aad).split(":")[0],
    rec: e.recipients.map((r) => ({ keys: Object.keys(r).sort(), role: r.role, epk: b64len(r.epk), iv: b64len(r.iv), wk: b64len(r.wk) })),
  });
  check("có tệp mẫu fixtures/envelope-sample.json", existsSync(file));
  if (existsSync(file)) {
    const fx = JSON.parse(readFileSync(file, "utf8"));
    check("phong bì giao diện cùng hình dạng với tệp mẫu Go kiểm (khoá, vai trò, độ dài byte)", shapeOf(env) === shapeOf(fx.envelope), `${shapeOf(env)} ≠ ${shapeOf(fx.envelope)}`);
    check("tệp mẫu tự nhất quán: aad = 'vnu-vc:' + vcIdHash, vcIdHash = sha3_256(vcId)",
      fx.envelope.aad === `vnu-vc:${fx.vcIdHash}` && fx.vcIdHash === "0x" + createHash("sha3-256").update(Buffer.from(fx.vcId, "utf8")).digest("hex"));
    check("tệp mẫu: kid của holder là thẻ hộp thư, kid của issuer là địa chỉ issuer",
      fx.envelope.recipients.find((r: { role: string }) => r.role === "holder")?.kid === fx.inboxTag &&
      fx.envelope.recipients.find((r: { role: string }) => r.role === "issuer")?.kid === fx.issuer);
  }
}

console.log("\n=== Liên kết chia sẻ (#k=…) ===");
const vp = { type: ["VerifiablePresentation"], holder: exp.holderDid, verifiableCredential: [byHolder] };
const { blob, key } = await encryptShare(vp);
check("Bản trình bày đã mã hoá không chứa bản rõ", !JSON.stringify(blob).includes("22028334") && !JSON.stringify(blob).includes("did:vnu"));
check("Khoá trong fragment là base64url 43 ký tự (256 bit)", /^[A-Za-z0-9_-]{43}$/.test(key));
check("Người xác minh có liên kết đầy đủ → mở được", sha3_256Hex(await decryptShare(blob, key)) === sha3_256Hex(vp));
check("Chỉ có bản mã (máy chủ, không có fragment) → không mở được", await throws(() => decryptShare(blob, Buffer.from(new Uint8Array(32)).toString("base64url"))));
check("Sửa bản mã của bản trình bày → phát hiện", await throws(() => decryptShare({ ...blob, ct: flip(blob.ct) }, key)));

console.log("\n=== Hiệu năng (Node, WebCrypto + @noble — không chạy PBKDF2) ===");
const N = 200;
const times: number[] = [];
for (let i = 0; i < N; i++) {
  const t0 = performance.now();
  const e = await encryptCredential(vc, vcIdHash, [
    { address: holder.address, role: "holder", ed25519PubHex: holder.publicKeyHex },
    { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
  ]);
  await decryptCredential(e, holder);
  times.push(performance.now() - t0);
}
times.sort((a, b) => a - b);
const p50 = times[Math.floor(N * 0.5)], p95 = times[Math.floor(N * 0.95)];
check(`Mã hoá (2 người nhận) + giải mã một văn bằng: p50 ${p50.toFixed(2)} ms, p95 ${p95.toFixed(2)} ms (< 50 ms)`, p95 < 50);

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} PASS  — ${failed.length ? failed.length + " FAIL" : "mã hoá văn bằng đúng đặc tả"}`);
process.exit(failed.length ? 1 : 0);
