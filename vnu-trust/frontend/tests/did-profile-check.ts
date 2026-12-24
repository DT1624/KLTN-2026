// HỒ SƠ DID (vòng 121) — logic thuần của src/lib/didProfile.ts, không mạng, không trình duyệt:
//   cd frontend && ../tests/node_modules/.bin/tsx tests/did-profile-check.ts
// Luồng và rào (mỗi ca một dòng "luồng — rào"):
//   M  multibase khoá  — khoá ghi sang publicKeyMultibase phải ĐÚNG chuẩn (đối chiếu @scure/base và vector did:key của W3C), khứ hồi không mất byte 0.
//   B  dựng tài liệu   — cập nhật chỉ thêm vnu:profile, giữ id/created/authentication/assertionMethod của bản trước.
//   D  suy ra hồ sơ    — quyền lấy từ bản ghi chuỗi (get_role), tên theo thứ tự ưu tiên.
//   N  cần cập nhật?   — banner chỉ hiện khi hồ sơ lệch chuỗi hoặc còn publicKeyHex.
//   C  đối chiếu chuỗi — chuỗi lỗi ⇒ unknown (không bao giờ match); không có vai trò / thu hồi ⇒ mismatch.
//   I  (v3) get_identity — MỘT lời gọi thay is_active_admin + is_active_issuer + get_delegator; JSON thật tests/fixtures/v3-chain.
//   V  (v3) DidProfileView.readGrant — đúng 3 lời gọi chuỗi (get_role, get_identity, get_root_admin), chạy trên chain.ts thật qua fullnode giả.
// Đặc tả (121, sửa): tài liệu MỚI dùng verificationMethod type "Multikey" + publicKeyMultibase, @context có multikey/v1.
// Tính chất lên Go (so khoá, nghiêm ngặt) kiểm ở tests/api/contract.mjs, không lặp ở đây.
import { readFileSync } from "node:fs";
import { base58 } from "@scure/base";
import { ed25519 } from "@noble/curves/ed25519";
import { createProof } from "../src/lib/dataIntegrity";
import { addressFromPublicKeyHex, sha3_256Hex, type UnlockedWallet } from "../src/lib/wallet";
import { approvalNameOf, buildApprovalVc } from "../src/lib/approvalVc";
import {
  SIGNER_NOT_APPROVER, approvalCheckWithCouncil, approvalDocProblem, buildDidDocument, checkProfileAgainstChain, profileRecheckMs, deriveProfile, didUpdateGuards, keyFromVerificationMethod,
  needsProfileUpdate, publicKeyMultibase, readIdentity, readRoleRecord,
  type DidProfile, type RoleRecord, type ViewFn,
} from "../src/lib/didProfile";

let total = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  total++;
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  -> ${detail}` : ""}`);
};
const hex = (b: Uint8Array) => Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const A = (c: string) => "0x" + c.repeat(64);

// ---------- M. multibase ----------
console.log("\n=== M. publicKeyMultibase / keyFromVerificationMethod ===");
{
  // Vector công bố của did:key (W3C CCG): 'z' + base58btc(0xed 0x01 ‖ khoá Ed25519). Giải bằng thư viện ngoài.
  const W3C = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
  const raw = base58.decode(W3C.slice(1));
  const key = hex(raw.slice(2));
  check("M1 vector did:key của W3C: tiền tố 0xed01, khoá 32 byte", raw.length === 34 && raw[0] === 0xed && raw[1] === 0x01);
  check("M1 publicKeyMultibase(khoá) khớp chuỗi công bố", publicKeyMultibase(key) === W3C, publicKeyMultibase(key));
  check("M1 keyFromVerificationMethod đọc lại đúng khoá", keyFromVerificationMethod({ publicKeyMultibase: W3C }) === key);

  const keys: string[] = [hex(new Uint8Array(32)), "00" + "ab".repeat(31), "ff".repeat(32), "0000" + "12".repeat(30)];
  for (let i = 0; i < 16; i++) keys.push(hex(ed25519.getPublicKey(ed25519.utils.randomPrivateKey())));
  let enc = 0, rt = 0;
  for (const k of keys) {
    const want = "z" + base58.encode(Uint8Array.from([0xed, 0x01, ...Buffer.from(k, "hex")]));
    if (publicKeyMultibase("0x" + k) === want) enc++;
    if (keyFromVerificationMethod({ publicKeyMultibase: publicKeyMultibase(k) }) === k) rt++;
  }
  check(`M2 ${keys.length} khoá (có byte 0 đầu, toàn 0, toàn ff) mã hoá đúng như @scure/base`, enc === keys.length, `${enc}/${keys.length}`);
  check(`M2 khứ hồi mã hoá → giải ra đúng khoá`, rt === keys.length, `${rt}/${keys.length}`);

  let threw = false;
  try { publicKeyMultibase("ab".repeat(31)); } catch { threw = true; }
  check("M3 khoá 31 byte bị từ chối", threw);
  const k0 = "cd".repeat(32);
  const mb = publicKeyMultibase(k0);
  check("M3 thiếu tiền tố 'z' ⇒ null", keyFromVerificationMethod({ publicKeyMultibase: mb.slice(1) }) === null);
  check("M3 sai tiền tố multicodec ⇒ null", keyFromVerificationMethod({ publicKeyMultibase: "z" + base58.encode(Uint8Array.from([0xec, 0x01, ...Buffer.from(k0, "hex")])) }) === null);
  check("M3 ký tự ngoài bảng base58 (0, O, I, l) ⇒ null", keyFromVerificationMethod({ publicKeyMultibase: "z0OIl" }) === null);
  check("M3 publicKeyHex cũ (có 0x, chữ hoa) đọc về hex thường", keyFromVerificationMethod({ publicKeyHex: "0x" + "AB".repeat(32) }) === "ab".repeat(32));
  check("M3 publicKeyHex sai độ dài / không có khoá ⇒ null", keyFromVerificationMethod({ publicKeyHex: "ab" }) === null && keyFromVerificationMethod({}) === null && keyFromVerificationMethod(null) === null);
}

// ---------- B. dựng tài liệu ----------
console.log("\n=== B. buildDidDocument ===");
const pub = hex(ed25519.getPublicKey(ed25519.utils.randomPrivateKey()));
const did = "did:vnu:" + A("1");
const profile: DidProfile = { name: "Truong Thu", role: "issuer", grantedBy: A("2"), grantedByRole: "admin", grantedAt: 1796480179, roleVersion: 3 };
{
  const d = buildDidDocument({ did, publicKeyHex: pub });
  const vm = (d.verificationMethod as Record<string, unknown>[])[0]!;
  check("B1 đăng ký (không profile): @context [did/v1, multikey/v1], không vnu:profile", JSON.stringify(d["@context"]) === JSON.stringify(["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"]) && !("vnu:profile" in d));
  check("B1 khoá ghi dạng multibase, KHÔNG còn publicKeyHex", vm.publicKeyMultibase === publicKeyMultibase(pub) && !("publicKeyHex" in vm) && vm.type === "Multikey");
  check("B1 id/controller = did, key id = did#key-1; created/updated KHÔNG ghi vào thân (siêu dữ liệu DID Core, theo mã didProfile.ts)", d.id === did && d.controller === did && vm.id === `${did}#key-1` && !("created" in d) && !("updated" in d));
}
{
  const prev = {
    "@context": ["https://www.w3.org/ns/did/v1"], id: did, controller: did, created: "2026-01-02T03:04:05.000Z",
    verificationMethod: [{ id: `${did}#k0`, type: "Ed25519VerificationKey2020", controller: did, publicKeyHex: "0x" + pub }],
    authentication: [`${did}#k0`], assertionMethod: [`${did}#k0`],
  };
  const d = buildDidDocument({ did, publicKeyHex: pub, profile, prev });
  const vm = (d.verificationMethod as Record<string, unknown>[])[0]!;
  check("B2 cập nhật từ bản cũ: giữ key id, authentication, assertionMethod", vm.id === `${did}#k0` && JSON.stringify(d.authentication) === JSON.stringify([`${did}#k0`]) && JSON.stringify(d.assertionMethod) === JSON.stringify([`${did}#k0`]));
  check("B2 khoá cũ publicKeyHex được đổi sang multibase, cùng khoá", !("publicKeyHex" in vm) && keyFromVerificationMethod(vm) === pub);
  check("B2 từ bản cũ Ed25519VerificationKey2020: type đổi sang Multikey, @context có multikey/v1 và không còn ed25519-2020", vm.type === "Multikey" && JSON.stringify(d["@context"]).includes("security/multikey/v1") && !JSON.stringify(d["@context"]).includes("ed25519-2020"));
  check("B2 thêm @context vnu và vnu:profile đúng nội dung", JSON.stringify((d["@context"] as unknown[]).at(-1)) === JSON.stringify({ vnu: "https://vnu.edu.vn/ns/did#" }) && JSON.stringify(d["vnu:profile"]) === JSON.stringify(profile));
}

{
  // A9 (122): tai lieu truoc co nhieu khoa => cap nhat giu TOAN BO khoa (khong mat khoa phu cua chu DID); khoa Ed25519 phu doi sang Multikey, khoa la giu nguyen.
  const k2 = hex(ed25519.getPublicKey(ed25519.utils.randomPrivateKey()));
  const odd = { id: `${did}#odd`, type: "JsonWebKey2020", controller: did, publicKeyJwk: { kty: "OKP", crv: "Ed448", x: "AAAA" } };
  const prev = {
    id: did, controller: did,
    verificationMethod: [
      { id: `${did}#key-1`, type: "Ed25519VerificationKey2020", controller: did, publicKeyHex: "0x" + pub },
      { id: `${did}#key-2`, type: "Ed25519VerificationKey2020", controller: did, publicKeyHex: "0x" + k2 },
      odd,
    ],
    authentication: [`${did}#key-1`, `${did}#key-2`], assertionMethod: [`${did}#key-1`],
  };
  const d = buildDidDocument({ did, publicKeyHex: pub, profile, prev });
  const vms = d.verificationMethod as Record<string, unknown>[];
  check("B3 (A9) giữ đủ 3 khoá theo thứ tự, id không đổi", vms.length === 3 && vms.map((v) => v.id).join() === `${did}#key-1,${did}#key-2,${did}#odd`, vms.map((v) => v.id).join());
  check("B3 (A9) khoá Ed25519 phụ đổi sang Multikey cùng khoá, bỏ publicKeyHex", vms[1]!.type === "Multikey" && keyFromVerificationMethod(vms[1]) === k2 && !("publicKeyHex" in vms[1]!));
  check("B3 (A9) khoá không đọc được (Ed448 JWK) giữ nguyên từng trường", JSON.stringify(vms[2]) === JSON.stringify(odd));
  check("B3 (A9) authentication/assertionMethod của bản trước giữ nguyên (cả khoá phụ)", JSON.stringify(d.authentication) === JSON.stringify(prev.authentication) && JSON.stringify(d.assertionMethod) === JSON.stringify(prev.assertionMethod));
}

// ---------- D. suy ra hồ sơ ----------
console.log("\n=== D. deriveProfile ===");
const rec: RoleRecord = { approvedBy: A("a"), approvedAt: 1796480179, version: 3, vcTypeMask: 7, delegationCid: "bafkreiabc", expiresAt: 0, status: 1 };
const base = { address: A("1"), isActiveAdmin: false, isActiveIssuer: true, record: rec };
{
  let p = deriveProfile({ ...base, rootAdmin: A("c"), delegator: A("b"), prevProfile: { name: "Cu", grantedBy: A("d") }, entityLabel: "Nhan", approvalDoc: { name: "Tu chung thu", code: "UET" } });
  check("D1 tên ưu tiên chứng thư phê duyệt > profile cũ > nhãn; mã theo chứng thư", p.name === "Tu chung thu" && p.code === "UET");
  // 124.3B (r121_b): grantedBy chi lay tu record.approvedBy (get_role), KHONG tu rootAdmin (A("c")), delegator (A("b")) hay profile cu (A("d")); record.approvedBy = A("a").
  check("D2 (r121_b) lần gọi có rootAdmin+delegator+prevProfile: grantedBy === approvedBy của bản ghi (A(a))", p.grantedBy === A("a"));
  p = deriveProfile({ ...base, prevProfile: { name: "Cu" }, entityLabel: "Nhan" });
  check("D1 không có chứng thư ⇒ lấy profile cũ", p.name === "Cu");
  p = deriveProfile({ ...base, entityLabel: "Nhan" });
  check("D1 chỉ còn nhãn ⇒ lấy nhãn; không có gì ⇒ không có khoá name", p.name === "Nhan" && !("name" in deriveProfile(base)));
  check("D2 grantedBy/grantedAt/roleVersion/approvalCid lấy từ bản ghi chuỗi, không từ rootAdmin/delegator/profile cũ",
    p.grantedBy === A("a") && p.grantedAt === rec.approvedAt && p.roleVersion === 3 && p.approvalCid === "bafkreiabc");
  const noCid = deriveProfile({ ...base, record: { ...rec, delegationCid: undefined } });
  check("D2 bản ghi không có CID ⇒ không có khoá approvalCid", !("approvalCid" in noCid));
  const root = deriveProfile({ ...base, record: { ...rec, approvedBy: A("c") }, rootAdmin: A("c") });
  const viaIss = deriveProfile({ ...base, delegator: A("b") });
  const viaAdm = deriveProfile({ ...base, delegator: null });
  check("D3 grantedByRole: người cấp là root ⇒ root; có người uỷ quyền ⇒ issuer; còn lại ⇒ admin", root.grantedByRole === "root" && viaIss.grantedByRole === "issuer" && viaAdm.grantedByRole === "admin");
  check("D3 (A6) bản ghi admin: get_delegator (nếu có) KHÔNG làm grantedByRole thành issuer — chỉ xét khi role=issuer",
    deriveProfile({ ...base, isActiveAdmin: true, isActiveIssuer: false, delegator: A("b") }).grantedByRole === "admin");
  check("D4 role: admin còn sống ⇒ admin (khớp bản ghi get_role); chỉ issuer ⇒ issuer",
    deriveProfile({ ...base, isActiveAdmin: true, isActiveIssuer: true }).role === "admin" && deriveProfile(base).role === "issuer");
  check("D5 địa chỉ ngắn được chuẩn hoá 0x + 64 hex thường", deriveProfile({ ...base, record: { ...rec, approvedBy: "0xEDE7F6B3" } }).grantedBy === "0x" + "ede7f6b3".padStart(64, "0"));
}

// ---------- A. chứng thư phê duyệt (approvalDocProblem) ----------
// Cùng một hàm cho verify.ts (checkIssuerName) và DidProfileView.readGrant (A7): mỗi rào một ca; ca verify-check.ts "ten don vi: ..." kiểm đường verify.ts.
console.log("\n=== A. approvalDocProblem ===");
{
  const addr = A("5"), signer = A("6");
  const ok = { type: "VNUDelegationCredential", name: "Truong Thu", issuer: "did:vnu:" + signer, issuerAddress: signer, subject: addr, vcTypeMask: 25 };
  const hashOf = (d: Record<string, unknown>) => sha3_256Hex(d);
  const info = (d: Record<string, unknown>, by = signer) => ({ hash: hashOf(d), approvedBy: by });
  check("A1 chứng thư đúng ⇒ null", approvalDocProblem(ok, addr, info(ok)) === null);
  check("A1 băm viết HOA trên chuỗi vẫn khớp, địa chỉ ngắn/hoa vẫn khớp", approvalDocProblem(ok, addr.toUpperCase().replace("0X", "0x"), { hash: hashOf(ok).toUpperCase().replace("0X", "0x"), approvedBy: signer.toUpperCase().replace("0X", "0x") }) === null);
  check("A2 băm lệch (nội dung bị sửa sau khi neo) ⇒ 'đã bị sửa'", approvalDocProblem({ ...ok, name: "Sua" }, addr, info(ok)) === "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).");
  check("A2 băm trên chuỗi rỗng ⇒ từ chối (không coi rỗng là khớp)", approvalDocProblem(ok, addr, { hash: "", approvedBy: signer }) === "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).");
  const wrongType = { ...ok, type: "VNUDegreeCredential" }, otherSubj = { ...ok, subject: A("7") };
  check("A3 sai type ⇒ 'không dành cho đơn vị cấp này' (dù băm khớp)", approvalDocProblem(wrongType, addr, info(wrongType)) === "Chứng thư phê duyệt không dành cho đơn vị cấp này.");
  check("A3 subject khác địa chỉ đang xét ⇒ cùng thông điệp", approvalDocProblem(otherSubj, addr, info(otherSubj)) === "Chứng thư phê duyệt không dành cho đơn vị cấp này.");
  const otherSigner = { ...ok, issuerAddress: A("8") };
  check("A4 (A7) issuerAddress ≠ approvedBy trên chuỗi ⇒ 'Người ký chứng thư khác người phê duyệt…' (dù băm khớp)", approvalDocProblem(otherSigner, addr, info(otherSigner)) === "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.", String(approvalDocProblem(otherSigner, addr, info(otherSigner))));
  for (const [label, d] of [["thiếu name", (() => { const { name: _n, ...r } = ok; return r; })()], ["name rỗng", { ...ok, name: "" }], ["name toàn khoảng trắng", { ...ok, name: "  " }], ["name không phải chuỗi", { ...ok, name: 7 }]] as const)
    check(`A5 ${label} ⇒ 'không ghi tên đơn vị'`, approvalDocProblem(d as Record<string, unknown>, addr, info(d as Record<string, unknown>)) === "Chứng thư phê duyệt không ghi tên đơn vị.");
  const cyc: Record<string, unknown> = { ...ok }; cyc.self = cyc;
  check("A6 tài liệu không băm được (vòng lặp) ⇒ từ chối, không ném", approvalDocProblem(cyc, addr, info(ok)) === "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).");
}

// Ví vừa đổi khoá: tài liệu còn ghi khoá cũ.
{
  const fresh = (key: string) => ({ status: "active", integrityOk: true, document: { verificationMethod: [{ id: "#key-1", publicKeyHex: key }] } });
  const K0 = "11".repeat(32), K1 = "22".repeat(32);
  check("KR1 chưa biết khoá ví có hiện hành không ⇒ không ký đè khoá trong tài liệu", didUpdateGuards(fresh(K0), "0x" + K1, null, null)?.includes("khác khoá của ví") === true);
  check("KR2 chuỗi xác nhận khoá ví hiện hành ⇒ được ký, không đòi quyền khi chỉ thay khoá", didUpdateGuards(fresh(K0), "0x" + K1, null, null, true) === null);
  check("KR3 DID không hoạt động hoặc tài liệu lệch bản neo vẫn chặn", didUpdateGuards({ ...fresh(K0), status: "suspended" }, K1, null, null, true) !== null && didUpdateGuards({ ...fresh(K0), integrityOk: false }, K1, null, null, true) !== null);
  check("KR4 cập nhật hồ sơ vẫn đòi quyền khớp chuỗi dù khoá hiện hành", didUpdateGuards(fresh(K1), K1, null, { roleVersion: 1, grantedAt: 1, grantedBy: "0x1" }, true) !== null);
  const doc = buildDidDocument({ did: "did:vnu:0x1", publicKeyHex: "0x" + K1, prev: { verificationMethod: [{ id: "#key-1", publicKeyHex: K0 }], "vnu:profile": { name: "A" } } as any, profile: { name: "A" } as any });
  check("KR5 tài liệu mới ghi khoá mới, giữ hồ sơ", keyFromVerificationMethod((doc.verificationMethod as any[])[0]) === K1 && (doc["vnu:profile"] as any).name === "A");
}

// ---------- AV. chứng thư phê duyệt dạng VC 2.0 có chữ ký (137.10 C, approvalVc.ts + approvalDocProblem dạng mới) ----------
// Đặc tả: băm khớp chuỗi → type là mảng có VerifiableCredential+VNUDelegationCredential → credentialSubject.address = đơn vị →
// name không rỗng → issuer = did:vnu:<approvedBy> → có khoá (thiếu ⇒ lỗi, KHÔNG đạt) → địa chỉ suy từ khoá = approvedBy → proof assertionMethod.
// Dạng cũ (type chuỗi) vẫn kiểm như mục A, bỏ qua khoá.
console.log("\n=== AV. approvalDocProblem dạng VC mới ===");
{
  const mk = (): UnlockedWallet => {
    const priv = ed25519.utils.randomPrivateKey();
    const pubHex = "0x" + hex(ed25519.getPublicKey(priv));
    const address = addressFromPublicKeyHex(pubHex);
    return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role: "issuer", label: "t", keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as unknown as UnlockedWallet;
  };
  const admin = mk(), unit = mk(), evil = mk();
  const keyOf = (w: UnlockedWallet) => w.publicKeyHex.replace(/^0x/, "");
  const AT = "2026-12-05T01:02:03.000Z";
  const { doc: vc, hash } = buildApprovalVc({ wallet: admin, subjectAddress: unit.address, subjectDid: unit.did, vcTypeMask: 25, expiresAt: 0, name: "Trường Đại học Công nghệ", code: "UET-01", approvedAt: AT });
  const info = { hash, approvedBy: admin.address };
  // Chứng thư dạng VC TRƯỚC 1a (verificationMethod "<did>#key-1"): cần khoá truyền vào, KHÔNG tự mang khoá. Dựng bằng createProof không vmDidKey.
  const vcK1 = (() => { const { proof: _p, ...bare } = vc as any; return createProof(bare, { wallet: admin, purpose: "assertionMethod", created: AT }); })();
  const infoK1 = { hash: sha3_256Hex(vcK1), approvedBy: admin.address };
  // key: null = không truyền khoá (undefined sẽ rơi về giá trị mặc định là khoá admin).
  const P = (d: Record<string, unknown>, i: { hash: string; approvedBy: string } = info, key: string | null = keyOf(admin), addr = unit.address) => {
    try { return approvalDocProblem(d, addr, i, key ?? undefined); } catch (e) { return `NÉM LỖI: ${(e as Error).message}`; } // bỏ một rào thì ca phải trượt, không làm văng cả bài
  };
  /** Sửa doc rồi tính lại băm (băm khớp bản đã sửa ⇒ chỉ rào sau băm bắt). */
  const tweak = (f: (d: any) => void, key: string | null = keyOf(admin), by = admin.address) => { const d = structuredClone(vc) as any; f(d); return P(d, { hash: sha3_256Hex(d), approvedBy: by }, key); };

  check("AV0 buildApprovalVc: VC 2.0, type 2 phần tử, issuer = DID ví, validFrom = proof.created = approvedAt, subject đủ trường",
    JSON.stringify(vc.type) === JSON.stringify(["VerifiableCredential", "VNUDelegationCredential"]) && vc.issuer === admin.did && vc.validFrom === AT && (vc.proof as any).created === AT
    && JSON.stringify(vc["@context"]) === JSON.stringify(["https://www.w3.org/ns/credentials/v2"])
    && JSON.stringify(vc.credentialSubject) === JSON.stringify({ id: unit.did, address: unit.address, vcTypeMask: 25, expiresAt: 0, name: "Trường Đại học Công nghệ", code: "UET-01" }), JSON.stringify(vc));
  check("AV0 hash trả về = sha3_256Hex(doc đủ proof) (băm neo là của bản có chữ ký)", hash === sha3_256Hex(vc) && hash !== sha3_256Hex((({ proof: _p, ...r }) => r)(vc as any)));
  check("AV0 code rỗng/khoảng trắng ⇒ không có khoá code", !("code" in (buildApprovalVc({ wallet: admin, subjectAddress: unit.address, subjectDid: unit.did, vcTypeMask: 1, expiresAt: 0, name: "X", code: "  ", approvedAt: AT }).doc.credentialSubject as object)));

  check("AV1 đủ khoá đúng ⇒ null (đạt)", P(vc) === null, String(P(vc)));
  check("AV1 khoá viết hoa / có 0x: khoá có 0x vẫn đạt", P(vc, info, admin.publicKeyHex) === null, String(P(vc, info, admin.publicKeyHex)));
  check("AV1 địa chỉ đơn vị viết HOA vẫn đạt", P(vc, info, keyOf(admin), unit.address.toUpperCase().replace("0X", "0x")) === null);
  const HASH_MSG = "Chứng thư phê duyệt không khớp bản băm trên chuỗi (đã bị sửa).";
  const sub = (d: any) => d.credentialSubject;
  {
    const d = structuredClone(vc) as any; sub(d).name = "Truong Dai hoc Cong nghe";
    check("AV2 sửa name (băm trên chuỗi là của bản gốc) ⇒ lỗi băm", P(d) === HASH_MSG, String(P(d)));
    const d1 = structuredClone(vc) as any; sub(d1).name = "Trường Đại học Công nghệ "; // 1 byte
    check("AV2 thêm đúng 1 byte vào name ⇒ lỗi băm", P(d1) === HASH_MSG);
    // Phát lại: bản CŨ cũng do chính admin ký hợp lệ cho cùng đơn vị, nhưng chuỗi đã neo băm của bản MỚI ⇒ phải lỗi băm (không được lọt nhờ chữ ký đúng).
    const older = buildApprovalVc({ wallet: admin, subjectAddress: unit.address, subjectDid: unit.did, vcTypeMask: 25, expiresAt: 0, name: "Tên cũ của đơn vị", approvedAt: "2026-01-01T00:00:00.000Z" });
    check("AV2 bản cũ do admin ký HỢP LỆ (tự nó đạt) nhưng băm trên chuỗi là của bản mới ⇒ lỗi băm", P(older.doc, { hash: older.hash, approvedBy: admin.address }) === null && P(older.doc) === HASH_MSG, String(P(older.doc)));
    check("AV2 bỏ proof ⇒ lỗi băm (băm neo gồm proof)", P((({ proof: _p, ...r }) => r)(vc as any)) === HASH_MSG);
  }
  const SIG = /^Chữ ký chứng thư phê duyệt không hợp lệ \(.*\)\.$/;
  const sigMsg = tweak((d) => { sub(d).name = "Truong Dai hoc Cong nghe"; });
  check("AV3 sửa name rồi tính lại băm (kẻ gian đồng bộ băm) ⇒ chữ ký trượt, nêu 'Chữ ký không khớp'", typeof sigMsg === "string" && SIG.test(sigMsg) && sigMsg.includes("Chữ ký không khớp"), String(sigMsg));
  {
    // ký bằng khoá khác nhưng ghi issuer = admin: proof tự nhận admin, khoá kiểm là của admin ⇒ trượt
    const { proof: _p, ...bare } = vc as any;
    const forged = createProof(bare, { wallet: { ...evil, did: admin.did } as UnlockedWallet, purpose: "assertionMethod", created: AT });
    const m = P(forged, { hash: sha3_256Hex(forged), approvedBy: admin.address });
    check("AV4 ký bằng khoá khác (issuer = admin) ⇒ lỗi chữ ký 'Chữ ký không khớp'", typeof m === "string" && SIG.test(m) && m.includes("Chữ ký không khớp"), String(m));
  }
  {
    // khoá đúng chữ ký (evil ký, issuer = DID evil) nhưng chuỗi ghi approvedBy = admin ⇒ lệch issuer / địa chỉ
    const forged = buildApprovalVc({ wallet: evil, subjectAddress: unit.address, subjectDid: unit.did, vcTypeMask: 25, expiresAt: 0, name: "N", approvedAt: AT });
    check("AV5 evil ký đúng chữ ký bằng khoá evil nhưng chuỗi ghi approvedBy=admin ⇒ 'Người ký chứng thư khác người phê duyệt'", P(forged.doc, { hash: forged.hash, approvedBy: admin.address }, keyOf(evil)) === "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
    check("AV5 evil ký + chuỗi ghi approvedBy=admin + đưa khoá admin ⇒ vẫn lỗi (issuer ≠ approvedBy)", P(forged.doc, { hash: forged.hash, approvedBy: admin.address }, keyOf(admin)) === "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
    // issuer = DID admin, proof hợp lệ bởi khoá evil, khoá trình ra = khoá evil: chữ ký đúng nhưng địa chỉ khoá ≠ approvedBy
    const { proof: _p, ...bare } = vc as any;
    const f2 = createProof(bare, { wallet: { ...evil, did: admin.did } as UnlockedWallet, purpose: "assertionMethod", created: AT });
    check("AV5 chữ ký ĐÚNG với khoá trình ra (evil) nhưng địa chỉ suy từ khoá ≠ approvedBy ⇒ 'Khoá ký … không thuộc người phê duyệt'",
      P(f2, { hash: sha3_256Hex(f2), approvedBy: admin.address }, keyOf(evil)) === "Khoá ký chứng thư không thuộc người phê duyệt ghi trên chuỗi.", String(P(f2, { hash: sha3_256Hex(f2), approvedBy: admin.address }, keyOf(evil))));
  }
  // Đặc tả đổi (1a): chứng thư do buildApprovalVc ký giờ là did:key (tự mang khoá) nên thiếu/sai khoá truyền vào không còn chặn; ca "cần khoá" chuyển sang dạng #key-1.
  check("AV6 (#key-1) thiếu khoá (undefined) ⇒ lỗi 'Chưa có khoá công khai…' (không đạt)", P(vcK1, infoK1, null) === "Chưa có khoá công khai của người phê duyệt để kiểm chữ ký chứng thư.", String(P(vcK1, infoK1, null)));
  check("AV6 (#key-1) khoá chuỗi rỗng ⇒ cùng lỗi", P(vcK1, infoK1, "") === "Chưa có khoá công khai của người phê duyệt để kiểm chữ ký chứng thư.");
  check("AV6 (#key-1) khoá sai độ dài ⇒ 'Khoá ký … không thuộc người phê duyệt' (không ném)", P(vcK1, infoK1, "abcd") === "Khoá ký chứng thư không thuộc người phê duyệt ghi trên chuỗi.");
  check("AV6 (#key-1) đủ khoá đúng ⇒ đạt (dạng trước 1a vẫn kiểm được)", P(vcK1, infoK1) === null, String(P(vcK1, infoK1)));
  check("AV7 issuer là DID khác approvedBy ⇒ 'Người ký … khác'", tweak((d) => { d.issuer = unit.did; }) === "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
  check("AV7 issuer không phải DID (chuỗi tuỳ ý) ⇒ cùng lỗi", tweak((d) => { d.issuer = "admin"; }) === "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
  check("AV7 issuer thiếu ⇒ cùng lỗi", tweak((d) => { delete d.issuer; }) === "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
  check("AV8 credentialSubject.address sai ⇒ 'không dành cho đơn vị cấp này'", tweak((d) => { sub(d).address = evil.address; }) === "Chứng thư phê duyệt không dành cho đơn vị cấp này.");
  check("AV8 credentialSubject.address thiếu ⇒ cùng lỗi", tweak((d) => { delete sub(d).address; }) === "Chứng thư phê duyệt không dành cho đơn vị cấp này.");
  check("AV8 chỉ credentialSubject.id đúng (address sai) vẫn lỗi", tweak((d) => { sub(d).address = evil.address; sub(d).id = unit.did; }) === "Chứng thư phê duyệt không dành cho đơn vị cấp này.");
  check("AV9 thiếu credentialSubject ⇒ 'không có chủ thể'", tweak((d) => { delete d.credentialSubject; }) === "Chứng thư phê duyệt không có chủ thể.");
  check("AV9 credentialSubject là mảng ⇒ 'không có chủ thể'", tweak((d) => { d.credentialSubject = [sub(d)]; }) === "Chứng thư phê duyệt không có chủ thể.");
  check("AV10 type thiếu VNUDelegationCredential ⇒ 'không đúng loại'", tweak((d) => { d.type = ["VerifiableCredential"]; }) === "Chứng thư phê duyệt không đúng loại.");
  check("AV10 type thiếu VerifiableCredential ⇒ 'không đúng loại'", tweak((d) => { d.type = ["VNUDelegationCredential"]; }) === "Chứng thư phê duyệt không đúng loại.");
  check("AV11 name rỗng/khoảng trắng/không phải chuỗi ⇒ 'không ghi tên đơn vị'", ["", "  ", 7].every((n) => tweak((d) => { sub(d).name = n; }) === "Chứng thư phê duyệt không ghi tên đơn vị."));
  check("AV12 thứ tự: băm lệch thắng khoá thiếu; địa chỉ sai thắng issuer sai; issuer sai thắng khoá thiếu",
    P({ ...vc, issuer: unit.did }, info, undefined) === HASH_MSG
    && tweak((d) => { sub(d).address = evil.address; d.issuer = unit.did; }, null) === "Chứng thư phê duyệt không dành cho đơn vị cấp này."
    && tweak((d) => { d.issuer = unit.did; }, null) === "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
  check("AV13 proof.proofPurpose = authentication (VC ký sai mục đích) ⇒ lỗi chữ ký",  (() => { const { proof: _p, ...bare } = vc as any; const d = createProof({ ...bare, holder: admin.did }, { wallet: admin, purpose: "authentication", created: AT }); delete (d as any).holder; const m = P(d, { hash: sha3_256Hex(d), approvedBy: admin.address }); return typeof m === "string" && SIG.test(m); })());

  // ---- 1a: chứng thư did:key tự chứng thực ----
  const b58 = (bytes: number[]): string => { // base58btc tự viết (BigInt), độc lập với src/lib/base58.ts và @scure/base
    const A58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let n = 0n; for (const b of bytes) n = n * 256n + BigInt(b);
    let o = ""; while (n > 0n) { o = A58[Number(n % 58n)]! + o; n /= 58n; }
    for (const b of bytes) { if (b === 0) o = "1" + o; else break; }
    return o;
  };
  const mbOf = (w: UnlockedWallet, pre = [0xed, 0x01]) => "z" + b58([...pre, ...Array.from(Buffer.from(keyOf(w), "hex"))]);
  const vmOf = (d: any) => d.proof.verificationMethod as string;
  check("AV16 buildApprovalVc ký verificationMethod = did:key:<mb>#<mb> với mb tính độc lập từ khoá ví", vmOf(vc) === `did:key:${mbOf(admin)}#${mbOf(admin)}`, vmOf(vc));
  check("AV16 did:key: KHÔNG truyền khoá vẫn đạt (khoá lấy từ proof)", P(vc, info, null) === null, String(P(vc, info, null)));
  check("AV16 did:key: khoá truyền vào ĐÚNG (có 0x, viết HOA) vẫn đạt", P(vc, info, admin.publicKeyHex.toUpperCase().replace("0X", "0x")) === null);
  check("AV17 did:key: khoá truyền vào KHÁC khoá trong proof ⇒ 'Khoá trong chứng thư khác khoá của người phê duyệt.'", P(vc, info, keyOf(evil)) === "Khoá trong chứng thư khác khoá của người phê duyệt.", String(P(vc, info, keyOf(evil))));
  check("AV17 did:key: khoá truyền vào sai độ dài ('abcd') ⇒ cùng lỗi (không lọt)", P(vc, info, "abcd") === "Khoá trong chứng thư khác khoá của người phê duyệt.");
  const BADKEY = "Khoá trong chứng thư không hợp lệ.";
  const setVm = (vm: string, key: string | null = null) => tweak((d) => { d.proof.verificationMethod = vm; }, key);
  check("AV18 did:key sai multicodec (0xec01 thay 0xed01) ⇒ 'Khoá trong chứng thư không hợp lệ.'", setVm(`did:key:${mbOf(admin, [0xec, 0x01])}#${mbOf(admin, [0xec, 0x01])}`) === BADKEY, String(setVm(`did:key:${mbOf(admin, [0xec, 0x01])}#${mbOf(admin, [0xec, 0x01])}`)));
  check("AV18 did:key sai multicodec, dù truyền đúng khoá admin ⇒ vẫn lỗi", setVm(`did:key:${mbOf(admin, [0x00, 0x01])}#${mbOf(admin, [0x00, 0x01])}`, keyOf(admin)) === BADKEY);
  check("AV18 did:key khoá 31 byte ⇒ lỗi", setVm(`did:key:z${b58([0xed, 0x01, ...Array(31).fill(7)])}#z${b58([0xed, 0x01, ...Array(31).fill(7)])}`) === BADKEY);
  check("AV19 did:key:A#B (hai mb khác nhau) ⇒ lỗi", setVm(`did:key:${mbOf(admin)}#${mbOf(evil)}`) === BADKEY && setVm(`did:key:${mbOf(evil)}#${mbOf(admin)}`, keyOf(admin)) === BADKEY);
  check("AV19 did:key không có phần #fragment ⇒ lỗi", setVm(`did:key:${mbOf(admin)}`) === BADKEY);
  check("AV20 did:key không phải base58 (có '0', 'O', 'I', 'l') ⇒ lỗi", setVm("did:key:z0OIl#z0OIl") === BADKEY && setVm(`did:key:z${"0".repeat(46)}#z${"0".repeat(46)}`) === BADKEY);
  check("AV20 did:key thiếu tiền tố multibase 'z' ⇒ lỗi", setVm(`did:key:${mbOf(admin).slice(1)}#${mbOf(admin).slice(1)}`) === BADKEY);
  {
    // Khoá did:key hợp lệ nhưng địa chỉ suy ra ≠ approvedBy: issuer ghi DID admin, proof ký + did:key bằng ví evil.
    const { proof: _p, ...bare } = vc as any;
    const f = createProof(bare, { wallet: { ...evil, did: admin.did } as UnlockedWallet, purpose: "assertionMethod", created: AT, vmDidKey: true });
    const m = P(f, { hash: sha3_256Hex(f), approvedBy: admin.address }, null);
    check("AV21 did:key hợp lệ của ví evil, chữ ký đúng, approvedBy = admin thật ⇒ 'Khoá ký … không thuộc người phê duyệt'", vmOf(f) === `did:key:${mbOf(evil)}#${mbOf(evil)}` && m === "Khoá ký chứng thư không thuộc người phê duyệt ghi trên chuỗi.", String(m));
    // Ví evil ký trọn vẹn (issuer = evil) nhưng chuỗi ghi approvedBy = admin ⇒ lệch issuer.
    const e2 = buildApprovalVc({ wallet: evil, subjectAddress: unit.address, subjectDid: unit.did, vcTypeMask: 25, expiresAt: 0, name: "N", approvedAt: AT });
    check("AV21 evil ký did:key của chính nó, approvedBy = admin ⇒ 'Người ký … khác người phê duyệt'", P(e2.doc, { hash: e2.hash, approvedBy: admin.address }, null) === "Người ký chứng thư khác người phê duyệt ghi trên chuỗi.");
  }
  {
    // did:key đúng khoá admin nhưng nội dung sửa + băm tính lại ⇒ chữ ký trượt (did:key không làm yếu kiểm chữ ký)
    const m = tweak((d) => { sub(d).name = "Truong Dai hoc Cong nghe"; }, null);
    check("AV22 did:key + sửa name, băm tính lại ⇒ 'Chữ ký không khớp'", typeof m === "string" && SIG.test(m) && m.includes("Chữ ký không khớp"), String(m));
  }

  // dạng cũ không đổi: type chuỗi ⇒ bỏ qua khoá (đưa khoá sai/thiếu cũng không ảnh hưởng)
  const old = { type: "VNUDelegationCredential", name: "Truong Thu", issuer: admin.did, issuerAddress: admin.address, subject: unit.address, vcTypeMask: 25 };
  const oi = { hash: sha3_256Hex(old), approvedBy: admin.address };
  check("AV14 dạng cũ vẫn null, dù không khoá / khoá sai", approvalDocProblem(old, unit.address, oi) === null && approvalDocProblem(old, unit.address, oi, keyOf(evil)) === null);
  check("AV14 dạng cũ vẫn lỗi như mục A khi sai subject", approvalDocProblem({ ...old, subject: evil.address }, unit.address, { hash: sha3_256Hex({ ...old, subject: evil.address }), approvedBy: admin.address }) === "Chứng thư phê duyệt không dành cho đơn vị cấp này.");

  // approvalNameOf
  const nm = (d: Record<string, unknown>) => JSON.stringify(approvalNameOf(d));
  check("AV15 approvalNameOf: dạng VC lấy name/code từ credentialSubject (trim)", nm({ credentialSubject: { name: "  A ", code: " B " }, name: "SAI" }) === '{"name":"A","code":"B"}');
  check("AV15 approvalNameOf: dạng cũ lấy từ gốc; rỗng ⇒ không có khoá", nm({ name: " Z ", code: "  " }) === '{"name":"Z"}' && nm({ name: 5 }) === "{}");
  check("AV15 approvalNameOf: credentialSubject là mảng ⇒ rơi về gốc", nm({ credentialSubject: [{ name: "x" }], name: "g" }) === '{"name":"g"}');
}

// ---------- G. rào trước khi ký cập nhật hồ sơ (didUpdateGuards) ----------
// Thứ tự ghi trong mã: DID hoạt động, khớp bản neo, đã tải được tài liệu, khoá khớp ví, quyền chuỗi chưa đổi.
console.log("\n=== G. didUpdateGuards ===");
{
  const walletPub = "0x" + pub;
  const goodDoc = { verificationMethod: [{ publicKeyMultibase: publicKeyMultibase(pub) }] };
  const fresh = (o: Partial<{ status: string; integrityOk: boolean | null | undefined; document: unknown }> = {}) => ({ status: "active", integrityOk: true as boolean | null | undefined, document: goodDoc as unknown, ...o });
  const baseline = { roleVersion: rec.version, grantedAt: rec.approvedAt, grantedBy: rec.approvedBy };
  const G = (f = fresh(), r: RoleRecord | null = rec, b = baseline, w = walletPub) => didUpdateGuards(f, w, r, b);
  check("G0 mọi điều kiện đạt ⇒ null (được ký)", G() === null);
  check("G1 DID bị thu hồi/tạm ngưng ⇒ 'DID không còn hoạt động…'", G(fresh({ status: "revoked" })) === "DID không còn hoạt động nên không cập nhật được." && G(fresh({ status: "suspended" })) === "DID không còn hoạt động nên không cập nhật được.");
  check("G2 tài liệu không khớp bản neo (integrityOk=false) ⇒ 'không khớp bản neo'", G(fresh({ integrityOk: false })) === "Tài liệu DID hiện hành không khớp bản neo trên chuỗi, không cập nhật.");
  check("G2 integrityOk null/undefined (chưa kiểm được) không chặn ở rào này", G(fresh({ integrityOk: null })) === null && G(fresh({ integrityOk: undefined })) === null);
  for (const [label, doc] of [["null", null], ["undefined", undefined], ["mảng", []], ["chuỗi", "x"]] as const)
    check(`G3 tài liệu hiện hành ${label} ⇒ 'Chưa tải được tài liệu DID hiện hành; thử lại sau.' (khác thông điệp khoá lệch)`, G(fresh({ document: doc })) === "Chưa tải được tài liệu DID hiện hành; thử lại sau.");
  const keyMsg = "Khoá trong tài liệu DID hiện hành khác khoá của ví này, không ký.";
  const other = hex(ed25519.getPublicKey(ed25519.utils.randomPrivateKey()));
  check("G4 khoá trong tài liệu ≠ khoá ví ⇒ 'Khoá … khác khoá của ví này'", G(fresh({ document: { verificationMethod: [{ publicKeyMultibase: publicKeyMultibase(other) }] } })) === keyMsg);
  check("G4 tài liệu không có verificationMethod / khoá không đọc được ⇒ cùng thông điệp", G(fresh({ document: {} })) === keyMsg && G(fresh({ document: { verificationMethod: [{ publicKeyHex: "zz" }] } })) === keyMsg);
  check("G4 khoá hex cũ (publicKeyHex) cùng khoá ví ⇒ được ký; ví viết hoa/0x vẫn khớp", G(fresh({ document: { verificationMethod: [{ publicKeyHex: "0x" + pub }] } })) === null && G(fresh(), rec, baseline, "0x" + pub.toUpperCase()) === null);
  check("G4 chỉ xét khoá ĐẦU (vm[0]): khoá ví nằm ở vị trí 2 ⇒ từ chối", G(fresh({ document: { verificationMethod: [{ publicKeyMultibase: publicKeyMultibase(other) }, { publicKeyMultibase: publicKeyMultibase(pub) }] } })) === keyMsg);
  const chainMsg = "Quyền trên chuỗi vừa thay đổi, hãy tải lại trang rồi thử lại.";
  check("G5 bản ghi vai trò mất (null) ⇒ 'Quyền trên chuỗi vừa thay đổi'", G(fresh(), null) === chainMsg);
  check("G5 roleVersion chuỗi ≠ bản cơ sở ⇒ từ chối", G(fresh(), { ...rec, version: rec.version + 1 }) === chainMsg);
  check("G5 approvedAt chuỗi ≠ grantedAt cơ sở ⇒ từ chối", G(fresh(), { ...rec, approvedAt: rec.approvedAt + 1 }) === chainMsg);
  check("G5 approvedBy chuỗi ≠ grantedBy cơ sở ⇒ từ chối; viết hoa/ngắn cùng địa chỉ thì không", G(fresh(), { ...rec, approvedBy: A("f") }) === chainMsg && G(fresh(), { ...rec, approvedBy: rec.approvedBy.toUpperCase().replace("0X", "0x") }) === null);
  check("G6 thứ tự: DID thu hồi thắng khoá lệch; khoá lệch thắng quyền đổi; tài liệu null thắng quyền đổi",
    G(fresh({ status: "revoked", document: null }), null) === "DID không còn hoạt động nên không cập nhật được."
    && G(fresh({ document: { verificationMethod: [{ publicKeyMultibase: publicKeyMultibase(other) }] } }), null) === keyMsg
    && G(fresh({ document: null }), null) === "Chưa tải được tài liệu DID hiện hành; thử lại sau.");
}

// ---------- N. cần cập nhật ----------
console.log("\n=== N. needsProfileUpdate ===");
{
  const facts = { role: "issuer" as const, grantedBy: A("a"), grantedAt: 100, roleVersion: 3 };
  const vmNew = [{ publicKeyMultibase: publicKeyMultibase(pub) }];
  const doc = (p: unknown, vm: unknown = vmNew) => ({ verificationMethod: vm, "vnu:profile": p });
  const ok = { role: "issuer", grantedBy: A("a"), grantedAt: 100, roleVersion: 3 };
  check("N1 chưa có vnu:profile ⇒ cần", needsProfileUpdate({ verificationMethod: vmNew }, facts) && needsProfileUpdate(null, facts) && needsProfileUpdate(undefined, facts));
  check("N2 hồ sơ khớp chuỗi + khoá multibase ⇒ không cần", !needsProfileUpdate(doc(ok), facts));
  for (const [k, v] of [["role", "admin"], ["grantedBy", A("e")], ["grantedAt", 101], ["roleVersion", 4]] as const)
    check(`N3 lệch ${k} ⇒ cần`, needsProfileUpdate(doc({ ...ok, [k]: v }), facts));
  check("N3 địa chỉ viết hoa cùng giá trị vẫn khớp (không cập nhật thừa)", !needsProfileUpdate(doc({ ...ok, grantedBy: "0x" + "A".repeat(64) }), facts));
  check("N4 hồ sơ khớp nhưng khoá còn publicKeyHex ⇒ cần (để chuyển sang multibase)", needsProfileUpdate(doc(ok, [{ publicKeyHex: "0x" + pub }]), facts));
}

// ---------- C. đối chiếu với chuỗi ----------
console.log("\n=== C. checkProfileAgainstChain / readRoleRecord ===");
{
  const all = (x: "unknown" | "match" | "mismatch") => ({ role: x, grantedBy: x, grantedAt: x, roleVersion: x });
  check("C0a chua hoi duoc chuoi => tu hoi lai", profileRecheckMs(all("unknown"), 1) === 5000 && profileRecheckMs(all("unknown"), 4) === 5000);
  check("C0b du 5 lan thi thoi, khong hoi mai", profileRecheckMs(all("unknown"), 5) === false);
  check("C0c da co ket luan (khop / khong khop) => khong hoi lai", profileRecheckMs(all("match"), 1) === false && profileRecheckMs(all("mismatch"), 1) === false && profileRecheckMs(undefined, 0) === false);
}
// JSON NGUYÊN VĂN của view get_role trên chuỗi thật (gói production, dò chỉ đọc vòng 121): u64 là chuỗi, status là số,
// địa chỉ viết ngắn (không đệm 0), vector<u8> là hex '0x…'.
const REAL_ROLE = [{
  approved_at: "1796480179", approved_by: "0x633bf30e3715a79036c3911956d61f93f3a2cb9bd686fc81695cf97d3b0dd360",
  delegation_vc_cid: "0x6261666b726569656a716736787a6d356c7a73676b79737676346a797337736c747636707333736c656163636d7377666c6a6a3368776637666d75",
  delegation_vc_hash: "0xb4c642ad4e8b8dc703fac5c90b4b31d0444ae1665b6015f04ee4133da51b87c1", expires_at: "0",
  owner: "0xfc89c324868734d19275cd19f4b2ae66bb82c0aa10560048e8d8b6c9b23afa56", status: 1, status_reason: "0x", status_updated_at: "1796480179", vc_type_mask: "7", version: "3",
}];
const REAL_ROOT = [{ approved_at: "1796358799", approved_by: "0xede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3", delegation_vc_cid: "0x", expires_at: "0", status: 1, vc_type_mask: "0", version: "1" }];
const ABORT_MSG = "Failed to execute function: VMError { major_status: ABORTED, sub_status: Some(2006), message: Some(\"0x9ef9…::authority::get_role at offset 60\") }";
const chainErr = (status: number | undefined, message: string) => Object.assign(new Error(message), { status });
const SUBJ = "0xfc89c324868734d19275cd19f4b2ae66bb82c0aa10560048e8d8b6c9b23afa56";
const FXV3 = new URL("../../tests/fixtures/v3-chain/", import.meta.url);
const fx = (n: string) => JSON.parse(readFileSync(new URL(n, FXV3), "utf8")).response as unknown[]; // JSON nguyên văn từ chuỗi cục bộ v3
const ID_ISSUER = fx("view-get_identity-issuer-active.json");
const ID_ADMIN = fx("view-get_identity-admin-active.json");
function fakeView(o: { role?: unknown[] | Error; identity?: unknown[] | Error } = {}) {
  const calls: Record<string, number> = {};
  const fn: ViewFn = async (name) => {
    calls[name] = (calls[name] ?? 0) + 1;
    if (name === "get_role") { if (o.role instanceof Error) throw o.role; return o.role ?? REAL_ROLE; }
    if (name === "get_identity") { if (o.identity instanceof Error) throw o.identity; return o.identity ?? ID_ISSUER; }
    throw new Error("view lạ " + name); // v3: is_active_*, get_delegator đã bỏ khỏi đường này
  };
  return { fn, calls };
}
/** Bản get_identity thật với vài trường ghi đè (giữ nguyên các trường còn lại của chuỗi). */
const idWith = (base: unknown[], over: Record<string, unknown>) => [{ ...(base[0] as Record<string, unknown>), ...over }];
const good: Partial<DidProfile> = { role: "issuer", grantedBy: "0x633bf30e3715a79036c3911956d61f93f3a2cb9bd686fc81695cf97d3b0dd360", grantedAt: 1796480179, roleVersion: 3 };
const states = (c: Record<string, string>) => Object.values(c).join(",");
{
  const r = await readRoleRecord(SUBJ, fakeView().fn);
  check("C0 đọc đúng JSON get_role thật: u64 chuỗi → số, status số, CID hex → chuỗi",
    r?.approvedAt === 1796480179 && r.version === 3 && r.vcTypeMask === 7 && r.status === 1 && r.expiresAt === 0 && r.approvedBy === good.grantedBy && r.delegationCid === "bafkreiejqg6xzm5lzsgkysvv4jys7sltv6ps3sleaccmswfljj3hwf7fmu", JSON.stringify(r));
  const rr = await readRoleRecord(SUBJ, fakeView({ role: REAL_ROOT }).fn);
  check("C0 địa chỉ ngắn của chuỗi (0xede7f6b3…) được đệm đủ 64 hex; cid '0x' ⇒ không có", rr?.approvedBy === "0x" + "0" + "ede7f6b38caab7ddfe757765fddbf07221f8b776c6395562faae571250708e3" && rr.delegationCid === undefined, rr?.approvedBy);
  check("C0 abort 2006 (không có vai trò) ⇒ null", (await readRoleRecord(SUBJ, fakeView({ role: chainErr(400, ABORT_MSG) }).fn).catch((e) => "THROWN: " + String((e as Error)?.message ?? e))) === null);
  let thrown = "";
  try { await readRoleRecord(SUBJ, fakeView({ role: chainErr(400, "Không kết nối được fullnode") }).fn); } catch (e) { thrown = String((e as Error).message); }
  check("C0 lỗi 400 KHÔNG phải abort ⇒ ném (không nuốt thành 'không có vai trò')", thrown.includes("Không kết nối"), thrown);
  thrown = "";
  try { await readRoleRecord(SUBJ, fakeView({ role: chainErr(500, ABORT_MSG) }).fn); } catch (e) { thrown = "x"; }
  check("C0 lỗi 5xx dù thông điệp có 'ABORTED' ⇒ ném", thrown === "x");
  check("C0 delegationHash: hex thường của delegation_vc_hash (get_role thật)", r?.delegationHash === "0xb4c642ad4e8b8dc703fac5c90b4b31d0444ae1665b6015f04ee4133da51b87c1", String(r?.delegationHash));
  const rU = await readRoleRecord(SUBJ, fakeView({ role: [{ ...REAL_ROLE[0], delegation_vc_hash: "0xB4C642AD" + "00".repeat(28) }] }).fn);
  check("C0 delegationHash viết HOA trên chuỗi ⇒ trả về chữ thường", rU?.delegationHash === "0xb4c642ad" + "00".repeat(28), String(rU?.delegationHash));
  const rNo = await readRoleRecord(SUBJ, fakeView({ role: [{ ...REAL_ROLE[0], delegation_vc_hash: undefined }] }).fn);
  check("C0 thiếu delegation_vc_hash ⇒ undefined (không ném, không chuỗi 'undefined')", rNo !== null && rNo.delegationHash === undefined, JSON.stringify(rNo));
  // get_role v3 THẬT (status_reason là số, delegation_vc_hash '0x' khi admin/đơn vị chưa có chứng thư) vẫn đọc được.
  const r3 = await readRoleRecord(SUBJ, fakeView({ role: fx("view-get_role-issuer.json") }).fn);
  check("C0 get_role v3 thật (issuer): approvedAt/version/vcTypeMask/status đúng, không có CID", r3?.approvedAt === 1797929037 && r3.version === 1 && r3.vcTypeMask === 3 && r3.status === 1 && r3.delegationCid === undefined, JSON.stringify(r3));
  check("C0 get_role v3 thật: delegation_vc_hash rỗng ('0x') không thành chuỗi hash giả", ["", "0x", undefined].includes(r3?.delegationHash as string | undefined), JSON.stringify(r3?.delegationHash));
  const r3a = await readRoleRecord(SUBJ, fakeView({ role: fx("view-get_role-admin.json") }).fn);
  check("C0 get_role v3 thật (admin) đọc được", r3a !== null && r3a.status === 1, JSON.stringify(r3a));
  check("C0 get_role v3: địa chỉ không có vai trò (JSON thật, abort) ⇒ null", await (async () => {
    const e = JSON.parse(readFileSync(new URL("view-get_role-dia-chi-la-loi.json", FXV3), "utf8"));
    return (await readRoleRecord(SUBJ, fakeView({ role: chainErr(e.http_status, JSON.stringify(e.response)) }).fn).catch((x) => "THROWN " + (x as Error).message)) === null;
  })());

  // I. readIdentity (get_identity): một lời gọi, đủ quyền + người uỷ quyền
  console.log("\n=== I. readIdentity (get_identity v3) ===");
  const idOf = async (name: string) => readIdentity(SUBJ, fakeView({ identity: fx(name) }).fn);
  const iIss = await idOf("view-get_identity-issuer-active.json");
  check("I1 đơn vị cấp hoạt động (JSON thật): issuerActive, không admin, không root, parent null (0x0)", iIss.issuerActive && !iIss.adminActive && !iIss.isRoot && iIss.parent === null, JSON.stringify(iIss));
  const iChild = await idOf("view-get_identity-issuer-con-co-cha.json");
  check("I2 đơn vị cấp dưới: parent = địa chỉ cấp trên (chuẩn hoá 0x + 64 hex)", iChild.parent === "0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c" && iChild.issuerActive, JSON.stringify(iChild));
  const iAdm = await idOf("view-get_identity-admin-active.json");
  check("I3 quản trị viên hoạt động: adminActive, không issuer", iAdm.adminActive && !iAdm.issuerActive && iAdm.parent === null, JSON.stringify(iAdm));
  const iAdmS = await idOf("view-get_identity-admin-suspended.json");
  check("I3 quản trị viên bị tạm ngưng: adminActive=false (admin_status 3 không bị coi là hoạt động)", !iAdmS.adminActive && !iAdmS.issuerActive, JSON.stringify(iAdmS));
  const iIssS = await idOf("view-get_identity-issuer-suspended.json");
  check("I3 đơn vị bị tạm ngưng: issuerActive=false", !iIssS.issuerActive, JSON.stringify(iIssS));
  const iRoot = await idOf("view-get_identity-root.json");
  check("I4 root: isRoot, adminActive (root coi là admin)", iRoot.isRoot && iRoot.adminActive, JSON.stringify(iRoot));
  const iNone = await idOf("view-get_identity-dia-chi-la.json");
  check("I5 địa chỉ lạ (không DID, không vai trò): mọi quyền false, parent null", !iNone.adminActive && !iNone.issuerActive && !iNone.isRoot && iNone.parent === null, JSON.stringify(iNone));
  const iShort = await readIdentity(SUBJ, fakeView({ identity: idWith(ID_ISSUER, { parent: "0xabc" }) }).fn);
  check("I6 parent viết ngắn ⇒ đệm đủ 64 hex", iShort.parent === "0x" + "abc".padStart(64, "0"), String(iShort.parent));
  const iNoParent = await readIdentity(SUBJ, fakeView({ identity: idWith(ID_ISSUER, { parent: undefined }) }).fn);
  check("I6 thiếu trường parent ⇒ null (không phải địa chỉ 0x0…0 giả)", iNoParent.parent === null, JSON.stringify(iNoParent));
  const idThrows = async (label: string, raw: unknown[] | Error) => {
    let m = ""; let ok = false;
    try { await readIdentity(SUBJ, fakeView({ identity: raw }).fn); ok = true; } catch (e) { m = String((e as Error).message); }
    check(`I7 ${label} ⇒ ném (không đoán quyền)`, !ok, "không ném");
    return m;
  };
  const badMsg = await idThrows("get_identity trả mảng rỗng", []);
  check("I7 thông điệp: 'get_identity trả dữ liệu không đúng dạng'", /get_identity trả dữ liệu không đúng dạng/.test(badMsg), badMsg);
  await idThrows("phần tử là null", [null]);
  await idThrows("phần tử là chuỗi", ["0x1"]);
  await idThrows("admin_active là chuỗi 'true'", idWith(ID_ISSUER, { admin_active: "true" }));
  await idThrows("thiếu issuer_active", idWith(ID_ISSUER, { issuer_active: undefined }));
  await idThrows("thiếu is_root", idWith(ID_ISSUER, { is_root: undefined }));
  await idThrows("issuer_active là số 1", idWith(ID_ISSUER, { issuer_active: 1 }));
  await idThrows("lỗi mạng", chainErr(undefined, "Không kết nối được fullnode"));

  let v = fakeView();
  let c = await checkProfileAgainstChain(good, SUBJ, v.fn);
  check("C1 hồ sơ khớp chuỗi ⇒ bốn trường match; đúng 2 lời gọi (get_role + get_identity 1 lần), không is_active_*/get_delegator", states(c) === "match,match,match,match" && v.calls.get_role === 1 && v.calls.get_identity === 1 && !v.calls.is_active_issuer && !v.calls.is_active_admin && !v.calls.get_delegator && Object.keys(v.calls).length === 2, JSON.stringify(v.calls));
  c = await checkProfileAgainstChain({ ...good, grantedAt: 1, roleVersion: 2 }, SUBJ, fakeView().fn);
  check("C2 chỉ trường lệch bị mismatch (grantedAt, roleVersion), role/grantedBy vẫn match", c.role === "match" && c.grantedBy === "match" && c.grantedAt === "mismatch" && c.roleVersion === "mismatch");
  c = await checkProfileAgainstChain({ ...good, grantedBy: A("9") }, SUBJ, fakeView().fn);
  check("C2 grantedBy khác người cấp thật ⇒ mismatch", c.grantedBy === "mismatch" && c.role === "match");
  c = await checkProfileAgainstChain(good, SUBJ, fakeView({ role: chainErr(400, ABORT_MSG) }).fn);
  check("C3 không có vai trò trên chuỗi ⇒ cả bốn mismatch", states(c) === "mismatch,mismatch,mismatch,mismatch", states(c));
  c = await checkProfileAgainstChain(good, SUBJ, fakeView({ role: [{ ...REAL_ROLE[0], status: 2 }], identity: idWith(ID_ISSUER, { issuer_active: false }) }).fn);
  check("C3 vai trò bị thu hồi (issuer_active=false) ⇒ role mismatch, không thể hiện 'Khớp chuỗi'", c.role === "mismatch", states(c));
  c = await checkProfileAgainstChain({ ...good, role: "admin" }, SUBJ, fakeView({ identity: idWith(ID_ISSUER, { admin_active: false }) }).fn);
  check("C3 hồ sơ ghi admin nhưng chuỗi không còn admin ⇒ role mismatch (đọc admin_active)", c.role === "mismatch");
  for (const [label, o] of [
    ["fullnode không nối được", { role: chainErr(undefined, "Không kết nối được fullnode") }],
    ["fullnode 5xx", { role: chainErr(503, "Fullnode trả lỗi 503") }],
    ["get_role đúng nhưng get_identity lỗi", { identity: chainErr(undefined, "Hết thời gian chờ") }],
    ["get_identity trả dữ liệu sai dạng", { identity: [{ admin_active: "yes" }] }],
    ["get_identity trả mảng rỗng", { identity: [] as unknown[] }],
    ["get_role trả dữ liệu sai dạng", { role: [] as unknown[] }],
  ] as const) {
    c = await checkProfileAgainstChain(good, SUBJ, fakeView(o).fn);
    check(`C4 ${label} ⇒ cả bốn unknown (không bao giờ match)`, states(c) === "unknown,unknown,unknown,unknown", states(c));
  }
  // Hồ sơ admin khớp chuỗi (get_identity của quản trị viên thật)
  v = fakeView({ identity: ID_ADMIN });
  c = await checkProfileAgainstChain({ ...good, role: "admin" }, SUBJ, v.fn);
  check("C1 hồ sơ admin + get_identity admin_active ⇒ role match, vẫn chỉ 2 lời gọi", c.role === "match" && v.calls.get_identity === 1 && Object.keys(v.calls).length === 2, JSON.stringify([c, v.calls]));
  c = await checkProfileAgainstChain({ ...good, role: undefined }, SUBJ, fakeView().fn);
  check("C5 hồ sơ không có role hợp lệ ⇒ role mismatch (không bỏ qua)", c.role === "mismatch");
}

// ---------- V. DidProfileView.readGrant: số lời gọi chuỗi ----------
console.log("\n=== V. DidProfileView.readGrant — số lời gọi chuỗi (chain.ts thật, fullnode giả có đếm) ===");
{
  const { buildSync } = await import("esbuild");
  const { createServer } = await import("node:http");
  const { fileURLToPath } = await import("node:url");
  const path = await import("node:path");
  const hereDir = path.dirname(fileURLToPath(import.meta.url));
  const viewCalls: string[] = [];
  let roleFx: unknown[] = fx("view-get_role-issuer.json"), idFx: unknown[] = ID_ISSUER;
  const rootFx = [(fx("view-get_identity-root.json")[0] as { auth_key: string }).auth_key]; // địa chỉ root lấy từ get_identity của root (JSON thật)
  const srv = createServer((req, res) => {
    let body = ""; req.on("data", (d) => (body += d)); req.on("end", () => {
      res.setHeader("content-type", "application/json");
      if (req.url === "/view") {
        const fn = String(JSON.parse(body).function).split("::").slice(1).join("::");
        viewCalls.push(fn);
        if (fn === "authority::get_role") return void res.end(JSON.stringify(roleFx));
        if (fn === "verifier_view::get_identity") return void res.end(JSON.stringify(idFx));
        if (fn === "authority::get_root_admin") return void res.end(JSON.stringify(rootFx));
      }
      res.statusCode = 404; res.end(JSON.stringify({ message: "khong co " + req.url, error_code: "x" }));
    });
  });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  const base = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;
  const srcPath = path.resolve(hereDir, "../src/components/DidProfileView.tsx");
  const out = buildSync({
    stdin: { contents: readFileSync(srcPath, "utf8") + "\nexport { readGrant };\n", resolveDir: path.dirname(srcPath), sourcefile: srcPath, loader: "tsx" },
    bundle: true, format: "esm", platform: "node", write: false, jsx: "automatic",
    define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: base, VITE_CONTRACT_ADDRESS: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01" }) },
  }).outputFiles[0]!.text;
  const mod = (await import("data:text/javascript;base64," + Buffer.from(out).toString("base64"))) as { readGrant: (a: string) => Promise<{ record: RoleRecord; delegator: string | null; rootAdmin: string } | null> };
  const rg = () => mod.readGrant(SUBJ).catch(() => null); // gọi hàm lạ ⇒ fullnode giả 404 ⇒ ném: vẫn để các phép đếm bên dưới báo lệch
  const g = await rg();
  check("V1 readGrant: ĐÚNG 3 lời gọi chuỗi (get_role, get_identity, get_root_admin), mỗi cái 1 lần", viewCalls.length === 3
    && viewCalls.slice().sort().join() === "authority::get_role,authority::get_root_admin,verifier_view::get_identity", viewCalls.join(","));
  check("V1 không còn is_active_*, get_delegator, get_info", !viewCalls.some((f) => /is_active|get_delegator|get_info/.test(f)));
  check("V1 kết quả: có bản ghi vai trò, người uỷ quyền null (parent 0x0), rootAdmin đệm đủ 64 hex", !!g && g.record.status === 1 && g.delegator === null && g.rootAdmin === rootFx[0], JSON.stringify(g));
  // Có người uỷ quyền: vẫn 3 lời gọi, delegator lấy từ parent của get_identity
  viewCalls.length = 0; idFx = fx("view-get_identity-issuer-con-co-cha.json");
  const g2 = await rg();
  check("V2 đơn vị cấp dưới: delegator = parent của get_identity, vẫn 3 lời gọi", g2?.delegator === "0x73968ccdd256d16faeb6526cc1d430eaf28f6ee68e8d59d0d7bd45463bbbf17c" && viewCalls.length === 3, JSON.stringify([g2?.delegator, viewCalls]));
  // Không có vai trò (abort) ⇒ null và dừng sớm: chỉ 1 lời gọi
  viewCalls.length = 0;
  const srv2role = roleFx; roleFx = [] as unknown[];
  const g3 = await mod.readGrant(SUBJ).then((x) => x, (e) => "THROWN " + (e as Error).message);
  check("V3 get_role trả dữ liệu rỗng ⇒ không gọi tiếp get_identity/get_root_admin bằng dữ liệu hỏng", typeof g3 === "string" || g3 === null, JSON.stringify(g3));
  roleFx = srv2role;
  srv.close();
}

// ---------- K. Chứng thư do hội đồng (multisig) phê duyệt ----------
// Quy tắc (didProfile.approvalCheckWithCouncil, 145.55): approvedBy trên chuỗi = ĐỊA CHỈ MULTISIG (không có khoá); chứng thư ký bằng khoá một thành viên
// (did:key), issuer = did:vnu:<multisig>. Chỉ hỏi `owners` khi khoá ký không thuộc approvedBy. Nguồn: fixture multisig/40 (lỗi "không phải multisig").
console.log("\n=== K. Chứng thư do hội đồng phê duyệt ===");
{
  const { buildSync } = await import("esbuild");
  const http = await import("node:http");
  const { fileURLToPath } = await import("node:url");
  const path = await import("node:path");
  const hereDir = path.dirname(fileURLToPath(import.meta.url));
  const mkW = (): UnlockedWallet => { const priv = ed25519.utils.randomPrivateKey(); const pub = "0x" + hex(ed25519.getPublicKey(priv)); const a = addressFromPublicKeyHex(pub); return { address: a, publicKeyHex: pub, did: `did:vnu:${a}`, role: "admin", label: "m", keyPair: { privateKey: priv, publicKeyHex: pub, address: a } } as UnlockedWallet; };
  const M1 = mkW(), M2 = mkW(), M3 = mkW(), OUT = mkW();
  const MS = A("d"), SUBJ = A("5"), NOW = "2026-12-01T00:00:00.000Z";
  // chứng thư đúng quy ước: issuer = did:vnu:<multisig>, ký bằng khoá thành viên (did:key)
  const cert = (signer: UnlockedWallet, o: { issuerAddr?: string; name?: string; addr?: string } = {}) => {
    const unsigned = { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiableCredential", "VNUDelegationCredential"], issuer: `did:vnu:${o.issuerAddr ?? MS}`, validFrom: NOW,
      credentialSubject: { id: `did:vnu:${o.addr ?? SUBJ}`, address: o.addr ?? SUBJ, vcTypeMask: 63, expiresAt: 0, name: o.name ?? "Truong A" } };
    const doc = createProof(unsigned, { wallet: signer, purpose: "assertionMethod", created: NOW, vmDidKey: true });
    return { doc, hash: sha3_256Hex(doc) };
  };
  let ownersCalls = 0;
  const views = (r: string[] | "single" | null | "throw") => ({ getMultisigOwners: async (_a: string) => { ownersCalls++; if (r === "throw") throw new Error("mang"); return r; } });
  const run = (c: { doc: Record<string, unknown>; hash: string }, v: ReturnType<typeof views>, approvedBy = MS, key?: string) =>
    approvalCheckWithCouncil(c.doc, SUBJ, { hash: c.hash, approvedBy }, key, [], v);

  ownersCalls = 0; const a = await run(cert(M1), views([M1.address, M2.address, M3.address]));
  check("K-a người ký là thành viên hiện tại ⇒ ĐẠT, không cảnh báo; hỏi owners đúng 1 lần", a.problem === null && !a.unread && !a.formerSigner && ownersCalls === 1, JSON.stringify(a));
  ownersCalls = 0; const b = await run(cert(OUT), views([M1.address, M2.address, M3.address]));
  check("K-b người ký NGOÀI danh sách hiện tại (đã rời hội đồng) ⇒ vẫn ĐẠT nhưng formerSigner=true (cảnh báo approver-left-council)", b.problem === null && b.formerSigner === true && !b.unread, JSON.stringify(b));
  ownersCalls = 0; const c1 = await run(cert(M1), views(null)); const c2 = await run(cert(M1), views("throw"));
  check("K-c owners null hoặc view ném lỗi ⇒ unread=true, KHÔNG đạt (problem khác null) — không bao giờ coi là đạt khi chuỗi im lặng", c1.unread && c1.problem !== null && c2.unread && c2.problem !== null && !c1.formerSigner && !c2.formerSigner, JSON.stringify([c1, c2]));
  const d = await run(cert(M1), views("single"));
  check("K-d chuỗi trả 'single' (ví đơn) mà khoá ký lệch approvedBy ⇒ KHÔNG đạt (SIGNER_NOT_APPROVER), unread=false", d.problem === SIGNER_NOT_APPROVER && !d.unread && !d.formerSigner, JSON.stringify(d));
  // e: ví đơn khớp khoá ⇒ không gọi owners
  ownersCalls = 0; const single = cert(M1, { issuerAddr: M1.address }); const e = await run(single, views([M2.address]), M1.address);
  check("K-e ví đơn: khoá ký suy ra đúng approvedBy ⇒ ĐẠT và KHÔNG gọi getMultisigOwners (đếm 0 — không tốn lời gọi cho ví đơn)", e.problem === null && ownersCalls === 0, `${JSON.stringify(e)} gọi=${ownersCalls}`);
  // f: băm / chữ ký sai
  ownersCalls = 0; const good = cert(M1);
  const f1 = await run({ doc: { ...good.doc, "x:extra": 1 }, hash: good.hash }, views([M1.address]));
  check("K-f1 chứng thư bị sửa (băm không khớp chuỗi) ⇒ KHÔNG đạt, 'đã bị sửa', không hỏi owners (lỗi băm không phải SIGNER_NOT_APPROVER)", /không khớp bản băm/.test(f1.problem ?? "") && ownersCalls === 0, JSON.stringify(f1));
  ownersCalls = 0; const forged = { ...good.doc, proof: { ...(good.doc.proof as Record<string, unknown>), proofValue: "z" + "1".repeat(86) } };
  const f2 = await run({ doc: forged, hash: sha3_256Hex(forged) }, views([M1.address]));
  check("K-f2 băm khớp (kẻ gian neo lại băm của bản đã sửa chữ ký) nhưng chữ ký sai ⇒ KHÔNG đạt, 'Chữ ký chứng thư phê duyệt không hợp lệ'", /Chữ ký chứng thư phê duyệt không hợp lệ/.test(f2.problem ?? "") && !f2.formerSigner, JSON.stringify(f2));
  const f3 = await run(cert(M1, { issuerAddr: OUT.address }), views([M1.address]));
  check("K-f3 issuer ghi địa chỉ KHÁC approvedBy (đúng quy ước phải là did:vnu:<multisig>) ⇒ KHÔNG đạt 'Người ký chứng thư khác người phê duyệt'", /khác người phê duyệt/.test(f3.problem ?? ""), JSON.stringify(f3));
  const f4 = await run(cert(M1, { addr: A("6") }), views([M1.address]));
  check("K-f4 chứng thư dành cho đơn vị khác ⇒ KHÔNG đạt", /không dành cho đơn vị cấp này/.test(f4.problem ?? ""), JSON.stringify(f4));
  // g: isNotMultisigError — chạy chainViews().getMultisigOwners thật qua fullnode giả
  const fx40 = JSON.parse(readFileSync(path.resolve(hereDir, "../../tests/fixtures/multisig/40-view-owners-not-multisig.json"), "utf8")) as { cases: Array<{ request: { arguments: string[] }; http_status: number; response_text: string }> };
  let mode: "fixture" | "other-addr" | "500" | "429" | "ok" = "fixture"; let askAddr = ""; let hits = 0;
  const srv = http.createServer((req, res) => { let body = ""; req.on("data", (c) => (body += c)); req.on("end", () => {
    hits++; const arg = String((JSON.parse(body).arguments ?? [])[0]);
    res.setHeader("content-type", "application/json");
    const hit = fx40.cases.find((c) => c.request.arguments[0] === askAddr && /owners/.test(JSON.stringify(c.request)) && c.request.arguments[0] !== undefined && c.http_status === 400 && /MISSING_DATA/.test(c.response_text));
    if (mode === "fixture") { res.statusCode = 400; return res.end((fx40.cases.find((c) => c.request.arguments[0].toLowerCase().endsWith(arg.replace(/^0x0*/, "")) && /owners/.test(c.request.arguments.join() + "owners")) ?? fx40.cases[0]!).response_text); }
    if (mode === "other-addr") { res.statusCode = 400; return res.end(fx40.cases[0]!.response_text); }
    if (mode === "500") { res.statusCode = 500; return res.end(JSON.stringify({ message: "boom" })); }
    if (mode === "429") { res.statusCode = 429; return res.end(JSON.stringify({ message: "rate" })); }
    void hit; res.statusCode = 200; res.end(JSON.stringify([[M1.address, M2.address]]));
  }); });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  const baseUrl = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;
  const out = buildSync({ entryPoints: [path.resolve(hereDir, "../src/lib/verify.ts")], bundle: true, format: "esm", platform: "node", write: false,
    define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: baseUrl, VITE_CONTRACT_ADDRESS: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01" }) } }).outputFiles[0]!.text;
  const V = (await import("data:text/javascript;base64," + Buffer.from(out).toString("base64"))) as { chainViews: () => { getMultisigOwners(a: string): Promise<string[] | "single" | null> }; resetChainBreaker: () => void };
  const ADDR0 = fx40.cases[0]!.request.arguments[0]!, ADDRX = fx40.cases[2]!.request.arguments[0]!;
  V.resetChainBreaker(); askAddr = ADDR0; mode = "fixture"; hits = 0;
  const g1 = await V.chainViews().getMultisigOwners(ADDR0);
  check("K-g1 đúng thân lỗi THẬT của fixture 40 cho ĐÚNG địa chỉ hỏi ⇒ 'single' (ví đơn)", g1 === "single", String(g1));
  V.resetChainBreaker(); mode = "fixture"; const g1b = await V.chainViews().getMultisigOwners(ADDRX);
  check("K-g1b thân lỗi thật của địa chỉ khác trong fixture 40 (0x…abcde, địa chỉ ngắn đệm 0) cho đúng địa chỉ đó ⇒ 'single'", g1b === "single", String(g1b));
  V.resetChainBreaker(); mode = "other-addr"; const g2 = await V.chainViews().getMultisigOwners(ADDRX);
  check("K-g2 thân lỗi thật nhưng của ĐỊA CHỈ KHÁC (không phải địa chỉ vừa hỏi) ⇒ null (không coi là ví đơn)", g2 === null, String(g2));
  V.resetChainBreaker(); mode = "500"; const g3 = await V.chainViews().getMultisigOwners(ADDR0);
  check("K-g3 HTTP 500 ⇒ null (không phải 'ví đơn')", g3 === null, String(g3));
  V.resetChainBreaker(); mode = "429"; hits = 0; const g4 = await V.chainViews().getMultisigOwners(A("c"));
  check("K-g4 HTTP 429 ⇒ null sau khi thử lại (nút bận không được hiểu là 'ví đơn')", g4 === null && hits >= 2, `${g4} hits=${hits}`);
  V.resetChainBreaker(); mode = "ok"; const g5 = await V.chainViews().getMultisigOwners(A("e"));
  check("K-g5 trả danh sách ⇒ mảng địa chỉ chuẩn hoá 64 hex", Array.isArray(g5) && g5.length === 2 && g5.every((x) => /^0x[0-9a-f]{64}$/.test(x)), JSON.stringify(g5));
  srv.close();
  // h: CouncilForm dựng chứng thư đúng quy ước (issuer = did:vnu:<multisig>)
  const formSrc = readFileSync(path.resolve(hereDir, "../src/components/CouncilForm.tsx"), "utf8");
  const call = /buildApprovalVc\(\{[\s\S]*?\}\)/.exec(formSrc)?.[0] ?? "";
  check("K-h CouncilForm (chế độ hội đồng) truyền issuerAddress = multisig cho buildApprovalVc ⇒ issuer = did:vnu:<multisig> (đúng quy ước bộ xác minh); KHÔNG dùng DID của ví thành viên", /\.\.\.\(multisig \? \{ issuerAddress: multisig \} : \{\}\)/.test(call), call.replace(/\s+/g, " ").slice(0, 240));
  // K-h2: đặc tả đổi (145.57): buildApprovalVc nhận issuerAddress ⇒ issuer = did:vnu:<multisig>; bộ xác minh phải ĐẠT với approvedBy = multisig.
  // Đối chứng K-h2b (không issuerAddress) vẫn là DID thành viên ⇒ bị bác 'khác người phê duyệt'.
  const viaCouncil = buildApprovalVc({ wallet: M1, subjectAddress: SUBJ, subjectDid: `did:vnu:${SUBJ}`, vcTypeMask: 63, expiresAt: 0, name: "Truong A", approvedAt: NOW, issuerAddress: MS });
  const hv2 = await run(viaCouncil, views([M1.address]));
  check("K-h2 chứng thư dựng với issuerAddress = multisig ⇒ issuer = did:vnu:<multisig> và bộ xác minh ĐẠT (problem = null)", viaCouncil.doc.issuer === `did:vnu:${MS}` && hv2.problem === null, JSON.stringify(hv2));
  const viaBuilder = buildApprovalVc({ wallet: M1, subjectAddress: SUBJ, subjectDid: `did:vnu:${SUBJ}`, vcTypeMask: 63, expiresAt: 0, name: "Truong A", approvedAt: NOW });
  const hv = await run(viaBuilder, views([M1.address]));
  check("K-h2b (đối chứng) không có issuerAddress ⇒ issuer = DID thành viên ⇒ với approvedBy = multisig bị bác 'khác người phê duyệt'", /khác người phê duyệt/.test(hv.problem ?? "") && viaBuilder.doc.issuer === M1.did, JSON.stringify(hv));
}

console.log(`\n${failed ? `${failed}/${total} FAIL` : `${total}/${total} PASS  -- hồ sơ DID (logic thuần)`}`);
process.exit(failed ? 1 : 0);
