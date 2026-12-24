// W3C DATA INTEGRITY eddsa-jcs-2022 (vòng 121) — logic thuần của src/lib/dataIntegrity.ts + base58.ts:
//   cd frontend && ../tests/node_modules/.bin/tsx tests/data-integrity-check.ts
// Luồng và rào (mỗi ca một dòng "luồng — rào"):
//   V  véc-tơ chính thức  — w3c/vc-di-eddsa (fixtures/eddsa-jcs-2022): JCS, hash, hashData, chữ ký, proofValue phải ra ĐÚNG từng byte.
//   B  base58             — khứ hồi giữ byte 0 đầu; ký tự lạ bị từ chối.
//   R  vòng ký/kiểm       — createProof → verifyProof đạt; VP dùng authentication.
//   X  từ chối            — mỗi rào của verifyProof một ca (type, cryptosuite, created, purpose, verificationMethod, proofValue, nội dung, khoá).
//   J  JCS                — undefined/NaN/Infinity ném lỗi thay vì băm sai âm thầm.
// Phía Go chạy CÙNG fixture ở backend-go/internal/dataintegrity/dataintegrity_test.go (không lặp ca từ chối ở đó ngoài rào riêng của Go).
import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519";
import { base58 } from "@scure/base";
import { sha256 } from "@noble/hashes/sha256";
import { base58Decode, base58Encode } from "../src/lib/base58";
import { createProof, hashDataOf, jcs, keyFromDidKey, signBytes, stripProof, verifyBytes, verifyProof } from "../src/lib/dataIntegrity";
import type { UnlockedWallet } from "../src/lib/wallet";

let total = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  total++;
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  -> ${detail}` : ""}`);
};
const hex = (b: Uint8Array) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const FX = new URL("./fixtures/eddsa-jcs-2022/", import.meta.url);
const txt = (f: string) => readFileSync(new URL(f, FX), "utf8").trim();
const json = (f: string) => JSON.parse(readFileSync(new URL(f, FX), "utf8")) as Record<string, any>;

// ---------- V. véc-tơ chính thức ----------
console.log("\n=== V. véc-tơ w3c/vc-di-eddsa eddsa-jcs-2022 ===");
{
  const unsigned = json("unsigned.json");
  const signed = json("signedJCS.json");
  const kp = json("keyPair.json");
  const proofCfg = json("proofConfigJCS.json");

  check("V1 jcs(unsigned) == canonDocJCS", jcs(unsigned) === txt("canonDocJCS.txt"));
  check("V1 jcs(proofConfig) == proofCanonJCS", jcs(proofCfg) === txt("proofCanonJCS.txt"));
  check("V2 sha256(canonDoc) == docHashJCS (59b7cb62…)", hex(sha256(new TextEncoder().encode(jcs(unsigned)))) === txt("docHashJCS.txt"));
  check("V2 sha256(proofCanon) == proofHashJCS (66ab154f…)", hex(sha256(new TextEncoder().encode(jcs(proofCfg)))) === txt("proofHashJCS.txt"));
  const combined = hashDataOf(unsigned, proofCfg);
  check("V2 hashData = proofHash ‖ docHash == combinedHashJCS", hex(combined) === txt("combinedHashJCS.txt"));
  check("V2 hashData bỏ qua 'proof' trong tài liệu (ký trên bản đã có proof cho cùng kết quả)", hex(hashDataOf(signed, proofCfg)) === txt("combinedHashJCS.txt"));

  // Khoá riêng: multibase 'z' + base58btc(0x80 0x26 ‖ 32 byte) (Ed25519 private key multicodec).
  const raw = base58.decode(kp.privateKeyMultibase.slice(1));
  check("V3 privateKeyMultibase có tiền tố 0x8026 + 32 byte", raw.length === 34 && raw[0] === 0x80 && raw[1] === 0x26);
  const priv = raw.slice(2);
  const sig = signBytes(priv, combined);
  check("V3 signBytes == sigHexJCS (407cd126…)", hex(sig) === txt("sigHexJCS.txt"));
  check("V3 'z'+base58(sig) == sigBTC58JCS == signedJCS.proof.proofValue", "z" + base58Encode(sig) === txt("sigBTC58JCS.txt") && signed.proof.proofValue === txt("sigBTC58JCS.txt"));
  const pubRaw = base58.decode(kp.publicKeyMultibase.slice(1));
  const pub = pubRaw.slice(2);
  check("V3 khoá công khai suy từ khoá riêng == publicKeyMultibase", hex(ed25519.getPublicKey(priv)) === hex(pub));
  check("V4 verifyBytes(pub, hashData, sig) đạt", verifyBytes(pub, combined, sig));
  const bad = Uint8Array.from(sig); bad[0] ^= 1;
  check("V4 sửa 1 bit chữ ký ⇒ verifyBytes sai", !verifyBytes(pub, combined, bad));
  check("V4 base58Decode(proofValue) == sigHexJCS", hex(base58Decode(signed.proof.proofValue.slice(1))!) === txt("sigHexJCS.txt"));
}

// ---------- B. base58 ----------
console.log("\n=== B. base58btc ===");
{
  let ok = 0, n = 0;
  for (const b of [[], [0], [0, 0, 1], [0, 0xff, 0], [0xff, 0xff], Array.from({ length: 64 }, (_, i) => i * 4 % 256)]) {
    n++;
    const u = Uint8Array.from(b);
    const e = base58Encode(u);
    const back = base58Decode(e);
    if (e === base58.encode(u) && back && hex(back) === hex(u)) ok++;
  }
  check("B1 mã hoá == @scure/base và khứ hồi giữ byte 0 đầu / rỗng", ok === n, `${ok}/${n}`);
  check("B2 ký tự ngoài bảng (0, O, I, l) ⇒ null", base58Decode("z0") === null && base58Decode("1O") === null && base58Decode("Il") === null);
}

// ---------- R. vòng ký/kiểm ----------
console.log("\n=== R. createProof / verifyProof ===");
const priv = ed25519.utils.randomPrivateKey();
const pubHex = hex(ed25519.getPublicKey(priv));
const wallet = { keyPair: { privateKey: priv } } as unknown as UnlockedWallet;
const ISS = "did:vnu:0x" + "a".repeat(64), HOL = "did:vnu:0x" + "b".repeat(64);
const vc = { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiableCredential"], issuer: ISS, credentialSubject: { id: HOL, degree: "Cu nhan" } };
const vp = { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: HOL, verifiableCredential: [] as unknown[] };
const signedVC = createProof(vc, { wallet, purpose: "assertionMethod", created: "2026-12-06T01:02:03.000Z" });
const proofOf = (d: Record<string, any>) => d.proof as Record<string, any>;
const VCX = { purpose: "assertionMethod", controllerDid: ISS } as const;
{
  const p = proofOf(signedVC);
  check("R1 proof có đúng 5 trường chuẩn + proofValue 'z'", p.type === "DataIntegrityProof" && p.cryptosuite === "eddsa-jcs-2022" && p.verificationMethod === `${ISS}#key-1` && p.proofPurpose === "assertionMethod" && /^z[1-9A-HJ-NP-Za-km-z]+$/.test(p.proofValue));
  check("R1 stripProof(VC đã ký) == VC gốc (không đổi thân)", jcs(stripProof(signedVC)) === jcs(vc));
  check("R1 verifyProof(VC) đạt", verifyProof(signedVC, pubHex, VCX).ok);
  const signedVP = createProof({ ...vp, verifiableCredential: [signedVC] }, { wallet, purpose: "authentication" });
  check("R2 VP: verificationMethod = holder#key-1, purpose authentication, đạt", proofOf(signedVP).verificationMethod === `${HOL}#key-1` && verifyProof(signedVP, pubHex, { purpose: "authentication", controllerDid: HOL }).ok);
  check("R2 VP đã ký không qua được kiểm với purpose assertionMethod", !verifyProof(signedVP, pubHex, { purpose: "assertionMethod", controllerDid: HOL }).ok);
}

// ---------- X. từ chối ----------
console.log("\n=== X. verifyProof từ chối ===");
{
  const withProof = (patch: Record<string, unknown>) => ({ ...signedVC, proof: { ...proofOf(signedVC), ...patch } });
  const reject = (name: string, doc: Record<string, any>, want: RegExp, pub = pubHex, x: { purpose: "assertionMethod" | "authentication"; controllerDid: string } = VCX) => {
    const r = verifyProof(doc, pub, x);
    check(name, !r.ok && want.test(r.reason ?? ""), r.reason ?? "ĐẠT (sai)");
  };
  reject("X1 type khác DataIntegrityProof", withProof({ type: "Ed25519Signature2020" }), /type/);
  reject("X2 cryptosuite khác eddsa-jcs-2022", withProof({ cryptosuite: "eddsa-rdfc-2022" }), /cryptosuite/);
  reject("X3 created sai dạng (không có múi giờ)", withProof({ created: "2026-12-06 01:02:03" }), /created/);
  reject("X3 created không phải chuỗi", withProof({ created: 1796000000 }), /created/);
  reject("X4 proofPurpose sai (authentication cho VC)", withProof({ proofPurpose: "authentication" }), /proofPurpose/);
  reject("X5 verificationMethod của DID khác", withProof({ verificationMethod: `${HOL}#key-1` }), /verificationMethod/);
  reject("X5 verificationMethod đúng DID nhưng #key-2", withProof({ verificationMethod: `${ISS}#key-2` }), /verificationMethod/);
  reject("X5 controllerDid rỗng", signedVC, /verificationMethod/, pubHex, { purpose: "assertionMethod", controllerDid: "" });
  reject("X6 proofValue không bắt đầu 'z'", withProof({ proofValue: proofOf(signedVC).proofValue.slice(1) }), /proofValue/);
  reject("X6 proofValue sai độ dài (cắt 2 ký tự)", withProof({ proofValue: proofOf(signedVC).proofValue.slice(0, -2) }), /64 byte/);
  reject("X6 proofValue thiếu", withProof({ proofValue: undefined }), /proofValue/);
  // A2 (122): configOf = { ...proof bỏ proofValue, "@context": doc["@context"] }: ngữ cảnh của TÀI LIỆU thắng, proof không tự mang ngữ cảnh khác vào phần băm.
  {
    const evil = { ...signedVC, proof: { ...proofOf(signedVC), "@context": ["https://evil.example/ctx"] } };
    const r = verifyProof(evil, pubHex, VCX);
    check("X10 (A2) proof mang '@context' riêng KHÔNG đổi phần băm: chữ ký ký theo @context của tài liệu vẫn đạt", r.ok, r.reason ?? "");
    const { "@context": _c, ...noCtx } = signedVC as Record<string, unknown>;
    const r2 = verifyProof(noCtx, pubHex, VCX);
    check("X10 (A2) tài liệu thiếu '@context' ⇒ từ chối (không dựa vào '@context' của proof), có lý do", !r2.ok && (r2.reason ?? "") !== "", r2.reason ?? "ĐẠT (sai)");
    const swapped = { ...signedVC, "@context": ["https://www.w3.org/ns/credentials/v1"] };
    check("X10 (A2) đổi '@context' của tài liệu sau khi ký ⇒ chữ ký không khớp (ngữ cảnh nằm trong phần băm)", !verifyProof(swapped, pubHex, VCX).ok && /Chữ ký không khớp/.test(verifyProof(swapped, pubHex, VCX).reason ?? ""));
  }
  reject("X6 proofValue tiền tố multibase khác 'z' (thay 'z' bằng 'u', thân base58 vẫn giải ra đúng 64 byte)", withProof({ proofValue: "u" + proofOf(signedVC).proofValue.slice(1) }), /proofValue không phải multibase/);
  reject("X7 nội dung bị sửa sau khi ký", { ...signedVC, credentialSubject: { id: HOL, degree: "Tien si" } }, /Chữ ký không khớp/);
  reject("X7 proof bị sửa created sau khi ký (proofConfig nằm trong chữ ký)", withProof({ created: "2027-01-01T00:00:00Z" }), /Chữ ký không khớp/);
  reject("X8 khoá công khai khác", signedVC, /Chữ ký không khớp/, hex(ed25519.getPublicKey(ed25519.utils.randomPrivateKey())));
  reject("X9 không có proof", vc, /Không có proof/);
}

// ---------- D. domain/challenge của VP (task 137.10 A #4) ----------
// Đặc tả: createProof nhận domain (1-128 ký tự) và challenge (đúng 22 ký tự base64url) tuỳ chọn; cả hai nằm trong proofConfig nên chữ ký phủ chúng.
// VP không có hai trường thì proof/băm/chữ ký phải y như trước khi có tính năng (không thêm khoá, kể cả undefined).
console.log("\n=== D. domain / challenge ===");
{
  const VPX = { purpose: "authentication", controllerDid: HOL } as const;
  const CH = "AbCdEfGhIjKlMnOpQrStUv"; // 22 ký tự base64url
  const DOM = "did:vnu:0x" + "c".repeat(64);
  const base = { ...vp, verifiableCredential: [signedVC] };
  const created = "2026-12-06T01:02:03.000Z";
  const sv = createProof(base, { wallet, purpose: "authentication", created, domain: DOM, challenge: CH });
  const p = proofOf(sv);
  check("D1 VP có domain+challenge: proof mang đúng hai giá trị", p.domain === DOM && p.challenge === CH, JSON.stringify(p));
  check("D1 verifyProof đạt", verifyProof(sv, pubHex, VPX).ok, verifyProof(sv, pubHex, VPX).reason ?? "");
  const patched = (patch: Record<string, unknown>) => ({ ...sv, proof: { ...p, ...patch } });
  const without = (...ks: string[]) => ({ ...sv, proof: Object.fromEntries(Object.entries(p).filter(([k]) => !ks.includes(k))) });
  const rej = (name: string, doc: Record<string, any>) => {
    const r = verifyProof(doc, pubHex, VPX);
    check(name, !r.ok && /Chữ ký không khớp/.test(r.reason ?? ""), r.reason ?? "ĐẠT (sai)");
  };
  rej("D2 sửa domain sau khi ký ⇒ 'Chữ ký không khớp'", patched({ domain: "did:vnu:0x" + "d".repeat(64) }));
  rej("D2 sửa challenge sau khi ký ⇒ 'Chữ ký không khớp'", patched({ challenge: "ZZZZZZZZZZZZZZZZZZZZZZ" }));
  rej("D2 xoá domain ⇒ 'Chữ ký không khớp'", without("domain"));
  rej("D2 xoá challenge ⇒ 'Chữ ký không khớp'", without("challenge"));
  rej("D2 xoá cả hai ⇒ 'Chữ ký không khớp'", without("domain", "challenge"));
  const onlyDom = createProof(base, { wallet, purpose: "authentication", created, domain: DOM });
  const onlyCh = createProof(base, { wallet, purpose: "authentication", created, challenge: CH });
  check("D3 chỉ domain: proof không có khoá challenge, đạt", !("challenge" in proofOf(onlyDom)) && proofOf(onlyDom).domain === DOM && verifyProof(onlyDom, pubHex, VPX).ok);
  check("D3 chỉ challenge: proof không có khoá domain, đạt", !("domain" in proofOf(onlyCh)) && proofOf(onlyCh).challenge === CH && verifyProof(onlyCh, pubHex, VPX).ok);
  check("D3 chữ ký của ba biến thể khác nhau (hai trường đều vào băm)", new Set([proofOf(sv).proofValue, proofOf(onlyDom).proofValue, proofOf(onlyCh).proofValue]).size === 3);

  // Tương thích ngược: không truyền domain/challenge ⇒ đúng bằng ký tay trên proofConfig cũ (5 trường) — độc lập với createProof.
  const plain = createProof(base, { wallet, purpose: "authentication", created });
  const oldHead = { type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022", created, verificationMethod: `${HOL}#key-1`, proofPurpose: "authentication" };
  const oldSig = "z" + base58Encode(signBytes(priv, hashDataOf(base, { ...oldHead, "@context": base["@context"] })));
  check("D4 VP không domain/challenge: proof đúng 5 khoá cũ + proofValue, không khoá domain/challenge/undefined",
    Object.keys(proofOf(plain)).sort().join(",") === [...Object.keys(oldHead), "proofValue"].sort().join(","), Object.keys(proofOf(plain)).join(","));
  check("D4 VP không domain/challenge: proofValue == chữ ký tay trên proofConfig cũ (băm không đổi)", proofOf(plain).proofValue === oldSig);
  check("D4 truyền domain/challenge = undefined cho kết quả y hệt không truyền", jcs(createProof(base, { wallet, purpose: "authentication", created, domain: undefined, challenge: undefined })) === jcs(plain));
  check("D4 VP cũ vẫn đạt", verifyProof(plain, pubHex, VPX).ok);

  const throws = (o: { domain?: string; challenge?: string }) => { try { createProof(base, { wallet, purpose: "authentication", created, ...o }); return ""; } catch (e) { return String((e as Error).message); } };
  const d128 = "d".repeat(128);
  check("D5 domain đúng 128 ký tự ⇒ ký được, kiểm đạt", throws({ domain: d128 }) === "" && verifyProof(createProof(base, { wallet, purpose: "authentication", created, domain: d128 }), pubHex, VPX).ok);
  check("D5 domain 129 ký tự ⇒ ném 'domain phải dài 1-128'", /domain phải dài 1-128/.test(throws({ domain: "d".repeat(129) })), throws({ domain: "d".repeat(129) }));
  check("D5 domain rỗng ⇒ ném", /domain/.test(throws({ domain: "" })));
  for (const [label, c] of [["21 ký tự", CH.slice(1)], ["23 ký tự", CH + "A"], ["ký tự '+'", "AbCdEfGhIjKlMnOpQrSt+v"], ["ký tự '='", "AbCdEfGhIjKlMnOpQrStU="], ["rỗng", ""], ["có khoảng trắng", "AbCdEfGhIjKlMnOpQrSt v"]] as const) {
    check(`D6 challenge ${label} ⇒ ném 'challenge phải đúng 22 ký tự base64url'`, /challenge phải đúng 22 ký tự base64url/.test(throws({ challenge: c })), throws({ challenge: c }));
  }
  check("D6 challenge dùng '-' và '_' hợp lệ", throws({ challenge: "A-_-_-_-_-_-_-_-_-_-_A" }) === "");
}

// ---------- K. did:key tự chứng thực (1a) ----------
// Đặc tả: createProof(vmDidKey) ghi verificationMethod = did:key:<mb>#<mb>, mb = 'z' + base58btc(0xed01 ‖ khoá 32 byte);
// verifyProof nhận did:key khi khoá giải ra từ chính verificationMethod bằng khoá kiểm; dạng #key-1 không đổi.
console.log("\n=== K. did:key ===");
{
  // base58btc tự viết bằng BigInt, độc lập src/lib/base58.ts và @scure/base.
  const A58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const b58 = (bytes: number[]): string => {
    let n = 0n; for (const b of bytes) n = n * 256n + BigInt(b);
    let o = ""; while (n > 0n) { o = A58[Number(n % 58n)]! + o; n /= 58n; }
    for (const b of bytes) { if (b === 0) o = "1" + o; else break; }
    return o;
  };
  const mb = (key: number[], pre = [0xed, 0x01]) => "z" + b58([...pre, ...key]);
  const k1 = Array(32).fill(1);
  const want = mb(k1);
  check("K1 vector tay: khoá 32 byte 0x01 → multibase tính độc lập khớp @scure/base", want === "z" + base58.encode(Uint8Array.from([0xed, 0x01, ...k1])) && want.startsWith("z6Mk"), want);
  check("K1 keyFromDidKey(vector tay) = 01 x32", keyFromDidKey(`did:key:${want}#${want}`) === "01".repeat(32));
  const bad = (vm: string) => keyFromDidKey(vm) === null;
  check("K2 keyFromDidKey từ chối: sai multicodec, 31 byte, A≠B, thiếu #, không base58, thiếu 'z', không phải did:key",
    bad(`did:key:${mb(k1, [0xec, 0x01])}#${mb(k1, [0xec, 0x01])}`) && bad(`did:key:${mb(k1.slice(1))}#${mb(k1.slice(1))}`)
    && bad(`did:key:${want}#${mb(Array(32).fill(2))}`) && bad(`did:key:${want}`) && bad("did:key:z0OIl#z0OIl")
    && bad(`did:key:${want.slice(1)}#${want.slice(1)}`) && bad(`did:vnu:0x${"a".repeat(64)}#key-1`) && bad(`${ISS}#key-1`));
  const w = { keyPair: { privateKey: priv, publicKeyHex: "0x" + pubHex } } as unknown as UnlockedWallet;
  const mbw = mb(Array.from(unhex(pubHex)));
  const sd = createProof(vc, { wallet: w, purpose: "assertionMethod", created: "2026-12-06T01:02:03.000Z", vmDidKey: true });
  check("K3 createProof vmDidKey: verificationMethod = did:key:z6Mk…#z6Mk… (mb tính tay từ khoá ví)", proofOf(sd).verificationMethod === `did:key:${mbw}#${mbw}` && /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]+#z6Mk/.test(proofOf(sd).verificationMethod), proofOf(sd).verificationMethod);
  check("K3 không vmDidKey ⇒ vẫn <did>#key-1", proofOf(signedVC).verificationMethod === `${ISS}#key-1`);
  check("K3 verifyProof đạt với đúng khoá (kể cả HOA/0x), controllerDid tuỳ ý", verifyProof(sd, pubHex, VCX).ok && verifyProof(sd, "0x" + pubHex.toUpperCase(), VCX).ok && verifyProof(sd, pubHex, { purpose: "assertionMethod", controllerDid: "" }).ok);
  const other = hex(ed25519.getPublicKey(ed25519.utils.randomPrivateKey()));
  const r = verifyProof(sd, other, VCX);
  check("K4 khoá kiểm khác khoá trong did:key ⇒ từ chối, nêu 'did:key không khớp khoá kiểm'", !r.ok && /did:key không khớp khoá kiểm/.test(r.reason ?? ""), r.reason ?? "ĐẠT (sai)");
  const swapVm = (vm: string) => ({ ...sd, proof: { ...proofOf(sd), verificationMethod: vm } });
  const rb = verifyProof(swapVm(`did:key:${mb(k1, [0xec, 0x01])}#${mb(k1, [0xec, 0x01])}`), pubHex, VCX);
  check("K4 did:key sai multicodec ⇒ từ chối cùng lý do", !rb.ok && /did:key không khớp khoá kiểm/.test(rb.reason ?? ""), rb.reason ?? "ĐẠT (sai)");
  const rc = verifyProof(swapVm(`did:key:${mbw}#${mb(k1)}`), pubHex, VCX);
  check("K4 did:key:A#B ⇒ từ chối", !rc.ok && /did:key không khớp khoá kiểm/.test(rc.reason ?? ""));
  // did:key đúng khoá nhưng chữ ký ký bằng cấu hình proof #key-1 ⇒ proofConfig đổi ⇒ chữ ký trượt (verificationMethod nằm trong phần băm)
  const rd = verifyProof(swapVm(`did:key:${mbw}#${mbw}`), pubHex, VCX);
  const re = verifyProof({ ...signedVC, proof: { ...proofOf(signedVC), verificationMethod: `did:key:${mbw}#${mbw}` } }, pubHex, VCX);
  check("K5 đổi verificationMethod #key-1 → did:key sau khi ký ⇒ 'Chữ ký không khớp' (nằm trong phần băm); đặt lại đúng did:key ⇒ đạt", !re.ok && /Chữ ký không khớp/.test(re.reason ?? "") && rd.ok, re.reason ?? "ĐẠT (sai)");
  check("K5 sửa nội dung sau khi ký did:key ⇒ 'Chữ ký không khớp'", /Chữ ký không khớp/.test(verifyProof({ ...sd, credentialSubject: { id: HOL, degree: "Tien si" } }, pubHex, VCX).reason ?? ""));
}

// ---------- J. JCS ----------
console.log("\n=== J. jcs từ chối giá trị không biểu diễn được ===");
{
  const throws = (f: () => unknown) => { try { f(); return false; } catch { return true; } };
  check("J1 undefined lồng sâu ném lỗi", throws(() => jcs({ a: { b: [1, undefined] } })));
  check("J1 NaN ném lỗi", throws(() => jcs({ a: Number.NaN })));
  check("J1 Infinity ném lỗi", throws(() => jcs({ a: [Number.POSITIVE_INFINITY] })));
  check("J1 createProof với undefined trong thân ném lỗi (không ký nội dung bị bỏ âm thầm)", throws(() => createProof({ ...vc, extra: undefined }, { wallet, purpose: "assertionMethod" })));
  check("J2 verifyProof với NaN trong thân trả ok=false chứ không ném", !verifyProof({ ...signedVC, n: Number.NaN }, pubHex, VCX).ok);
  check("J3 jcs giữ thứ tự khoá, không khoảng trắng", jcs({ b: 1, a: [true, null, "x"] }) === '{"a":[true,null,"x"],"b":1}');
}

console.log(`\n${failed === 0 ? "TẤT CẢ ĐẠT" : "CÓ LỖI"}: ${total - failed}/${total}`);
process.exit(failed === 0 ? 0 : 1);
