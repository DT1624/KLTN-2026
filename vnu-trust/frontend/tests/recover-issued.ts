// Vong 143 F7: khoi phuc "nguoi nhan" cua don vi cap tu may chu -- src/lib/recoverIssued.ts (dac ta .run/143/SPEC.md F7).
//   ../tests/node_modules/.bin/tsx tests/recover-issued.ts
// Chua co module => DO voi thong diep "THIEU MODULE" (chap nhan o giai doan viet test truoc).
//
// Hop dong ham (dac ta): recoverIssued(rows: Credential[], wallet, deps) -> { restored, missing, failed: [{vcId, reason}] }
// Voi moi VC CHUA co trong ket "issuer": GET /issuer/credentials/{vcId}/envelope -> giai ma (decryptCredential) -> holderDid =
// credentialSubject.id -> vault.put("issuer", vcId, envelope, meta dung tu dong Credential, holderAddress null). TUAN TU.
// 404 => missing; loi khac / phong bi hong / khong dat kiem tra => failed kem ly do. VC da co trong ket => bo qua, KHONG goi API.
// `deps` KHONG duoc dac ta ten truong: bo kiem thu truyen { api, vault, store } (api.get giong lib/api.ts; vault = openVault(wallet, store));
// ham chi can dung mot trong cac truong do. `restored`/`missing` co the la so hoac mang ma: bo kiem thu chap nhan ca hai.
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";

const rows: boolean[] = [];
const check = (name: string, ok: boolean, d = "") => { rows.push(ok); console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${d ? "  -> " + d : ""}`); };
const finish = () => {
  const failed = rows.filter((x) => !x).length;
  console.log(`\n${rows.length - failed}/${rows.length} DAT${failed ? "  -- " + failed + " LOI" : "  -- khoi phuc nguoi nhan dung dac ta F7"}`);
  process.exit(failed ? 1 : 0);
};

let R: any;
try { R = await import("../src/lib/recoverIssued"); }
catch (e) {
  check("Nap src/lib/recoverIssued.ts", false, "THIEU MODULE: " + String((e as Error).message ?? e).split("\n")[0]);
  finish();
}
if (typeof R?.recoverIssued !== "function") { check("recoverIssued.ts export ham recoverIssued", false, "THIEU EXPORT: recoverIssued"); finish(); }

const V = await import("../src/lib/vault");
const { sealForInbox, decryptCredential } = await import("../src/lib/vcCrypto");
const { sha3_256Hex } = await import("../src/lib/wallet");
const { vcIdHash } = await import("../src/lib/vcid");
const { buildTree, leafOf } = await import("../src/lib/merkle");
const { ApiError } = await import("../src/lib/api");

const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const mkWallet = () => {
  const privateKey = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(privateKey);
  const address = hex(sha3_256(new Uint8Array([...pub, 0])));
  return { address, did: `did:vnu:${address}`, publicKeyHex: hex(pub), keyPair: { privateKey } };
};
const issuer = mkWallet(), holder = mkWallet();
const uuid = () => "urn:uuid:" + crypto.randomUUID();

// Dung 6 van bang that (phong bi that, Merkle that) nhu luc cap.
const N = 6;
const items: { vcId: string; plain: any; contentHash: string; env: any }[] = [];
for (let i = 0; i < N; i++) {
  const vcId = uuid();
  const plain = {
    "@context": ["https://www.w3.org/ns/credentials/v2"], id: vcId, type: ["VerifiableCredential"], issuer: issuer.did,
    credentialSubject: { id: holder.did, degree: "CN" + i },
    credentialStatus: [{ type: "BitstringStatusListEntry", statusListIndex: String(i) }],
  };
  const contentHash = sha3_256Hex(plain);
  const sealed = await sealForInbox(plain, vcIdHash(vcId), [
    { address: holder.address, role: "holder", ed25519PubHex: holder.publicKeyHex },
    { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
  ]);
  items.push({ vcId, plain, contentHash, env: sealed.envelope });
}
const tree = buildTree(items.map((x) => leafOf(x.contentHash)));
const rowOf = (k: number, o: Record<string, unknown> = {}) => ({
  vc_id: items[k]!.vcId, issuer_did: issuer.did, issuer_address: issuer.address, vc_type: 1, content_hash: items[k]!.contentHash,
  proof_value: "z" + "a".repeat(20), status_index: k, merkle_root: tree.root, merkle_proof: tree.proofs[k]!, anchor_tx_hash: "0x" + "9".repeat(64),
  status: "active", status_reason: null, issued_at: "2026-11-26T00:00:00.000Z", expires_at: null, tx_hash: "0x" + "9".repeat(64), ...o,
}) as any;

// k0: khoi phuc duoc. k1: may chu 404 (phong bi da xoa). k2: phong bi hong (bam sua ban ma). k3: da co trong ket.
// k4: phong bi dung nhung dong Credential co content_hash SAI => ket khong cho cat. k5: may chu tra 500.
const bad = structuredClone(items[2]!.env); bad.ct = bad.ct.slice(0, -6) + (bad.ct.endsWith("AAAAAA") ? "BBBBBB" : "AAAAAA");
const envByVc = new Map<string, any>([[items[0]!.vcId, items[0]!.env], [items[2]!.vcId, bad], [items[3]!.vcId, items[3]!.env], [items[4]!.vcId, items[4]!.env]]);
const calls: string[] = [];
let inflight = 0, maxInflight = 0;
const api = {
  get: async <T,>(path: string): Promise<T> => {
    calls.push(path); inflight++; maxInflight = Math.max(maxInflight, inflight);
    await new Promise((ok) => setTimeout(ok, 5));
    inflight--;
    const m = path.match(/^\/issuer\/credentials\/(.+)\/envelope$/);
    if (!m) throw new ApiError(404, "Không có tuyến");
    const id = decodeURIComponent(m[1]!);
    if (id === items[5]!.vcId) throw new ApiError(500, "Lỗi 500");
    const env = envByVc.get(id);
    if (!env) throw new ApiError(404, "Không tìm thấy phong bì");
    return { envelope: env } as T;
  },
};

const store = V.memoryVaultStore();
const vault = V.openVault(issuer as any, store);
const metaOf = (k: number) => ({
  issuerAddress: issuer.address, issuerDid: issuer.did, holderDid: holder.did, holderAddress: holder.address, vcType: 1,
  issuedAt: "2026-11-26T00:00:00.000Z", expiresAt: null, statusIndex: k, merkleRoot: tree.root, merkleProof: tree.proofs[k]!,
  contentHash: items[k]!.contentHash, proofValue: "z" + "a".repeat(20), anchorTxHash: "0x" + "9".repeat(64),
}) as any;
const pre = await vault.put("issuer", items[3]!.vcId, items[3]!.env, metaOf(3)); // k3 da co san
const deps = { api, vault, store };
const num = (v: any) => (Array.isArray(v) ? v.length : v);
const idsOf = (v: any): string[] | null => (Array.isArray(v) ? v.map((x) => (typeof x === "string" ? x : x?.vcId)) : null);

console.log("\n=== recoverIssued: ket hop 6 van bang ===");
const list = [rowOf(0), rowOf(1), rowOf(2), rowOf(3), rowOf(4, { content_hash: "0x" + "00".repeat(32) }), rowOf(5)];
const out = await R.recoverIssued(list, issuer, deps);
check("restored = 1 (chi k0)", num(out?.restored) === 1, JSON.stringify(out)?.slice(0, 200));
check("missing = 1 (k1: may chu 404)", num(out?.missing) === 1, JSON.stringify(out?.missing));
if (idsOf(out?.restored)) check("restored liet ke dung ma cua k0", JSON.stringify(idsOf(out.restored)) === JSON.stringify([items[0]!.vcId]));
if (idsOf(out?.missing)) check("missing liet ke dung ma cua k1", JSON.stringify(idsOf(out.missing)) === JSON.stringify([items[1]!.vcId]));
const fa = (out?.failed ?? []) as { vcId: string; reason: string }[];
check("failed co dung 3 muc: k2 (phong bi hong), k4 (khong dat kiem tra), k5 (may chu 500)",
  Array.isArray(fa) && fa.length === 3 && JSON.stringify(fa.map((x) => x.vcId).sort()) === JSON.stringify([items[2]!.vcId, items[4]!.vcId, items[5]!.vcId].sort()), JSON.stringify(fa.map((x) => x.vcId.slice(-6))));
const why = (k: number) => fa.find((x) => x.vcId === items[k]!.vcId)?.reason ?? "";
check("failed k2 co ly do la chuoi khong rong (phong bi hong)", typeof why(2) === "string" && why(2).length > 0, why(2));
check("failed k4 co ly do nhac kiem tra that bai (khong dat kiem tra / Hash noi dung)", /không đạt kiểm tra|Hash nội dung/.test(why(4)), why(4));
check("failed k5 co ly do tu may chu ('Lỗi 500'), KHONG bi tinh la missing", why(5).includes("Lỗi 500"), why(5));

console.log("\n=== Trang thai ket sau khoi phuc ===");
const r0 = await vault.get("issuer", items[0]!.vcId);
check("k0 co ban ghi side issuer trong ket", !!r0 && r0.side === "issuer" && r0.vcId === items[0]!.vcId);
check("k0: meta.holderDid = credentialSubject.id cua noi dung da giai ma", r0?.meta.holderDid === holder.did, r0?.meta.holderDid);
check("k0: meta.holderAddress = null (may chu khong biet nguoi nhan)", r0?.meta.holderAddress === null, String(r0?.meta.holderAddress));
check("k0: meta dung tu dong Credential (issuer, loai, hash, goc Merkle, bang chung, chi so, giao dich neo)",
  !!r0 && r0.meta.issuerAddress === issuer.address && r0.meta.issuerDid === issuer.did && r0.meta.vcType === 1 && r0.meta.contentHash === items[0]!.contentHash &&
  r0.meta.merkleRoot === tree.root && JSON.stringify(r0.meta.merkleProof) === JSON.stringify(tree.proofs[0]) && r0.meta.statusIndex === 0 &&
  r0.meta.anchorTxHash === "0x" + "9".repeat(64) && r0.meta.proofValue === "z" + "a".repeat(20) && r0.meta.issuedAt === "2026-11-26T00:00:00.000Z" && r0.meta.expiresAt === null, JSON.stringify(r0?.meta)?.slice(0, 200));
if (r0) {
  const plain = await decryptCredential(r0.envelope, { address: issuer.address, privateKey: issuer.keyPair.privateKey });
  check("k0: phong bi trong ket giai ma duoc bang khoa don vi, dung noi dung", (plain as any).credentialSubject?.degree === "CN0" && (plain as any).id === items[0]!.vcId);
}
for (const k of [1, 2, 4, 5]) check(`k${k}: KHONG co trong ket (khoi phuc that bai thi khong cat)`, (await vault.get("issuer", items[k]!.vcId)) === null);
const r3 = await vault.get("issuer", items[3]!.vcId);
check("k3: ban co san trong ket giu nguyen (storedAt khong doi, holderAddress cu van con)", !!r3 && r3.storedAt === pre.storedAt && r3.meta.holderAddress === holder.address);
check("k3: KHONG goi API cho van bang da co trong ket", !calls.some((c) => c.includes(encodeURIComponent(items[3]!.vcId)) || c.includes(items[3]!.vcId)), calls.join(" | ").slice(0, 200));
check("moi van bang chua co duoc goi DUNG MOT lan, dung duong dan /issuer/credentials/{vcId}/envelope",
  JSON.stringify([...calls].sort()) === JSON.stringify([0, 1, 2, 4, 5].map((k) => `/issuer/credentials/${encodeURIComponent(items[k]!.vcId)}/envelope`).sort()), calls.map((c) => c.slice(-20)).join(" | "));
check("tuan tu: khong bao gio hai loi goi API dong thoi (max dong thoi = 1)", maxInflight === 1, String(maxInflight));
check("goi theo thu tu cua danh sach dau vao", JSON.stringify(calls) === JSON.stringify([0, 1, 2, 4, 5].map((k) => `/issuer/credentials/${encodeURIComponent(items[k]!.vcId)}/envelope`)), calls.map((c) => c.slice(-12)).join(","));

console.log("\n=== Chay lai / bien ===");
calls.length = 0;
const again = await R.recoverIssued([rowOf(0), rowOf(3)], issuer, deps);
check("chay lai voi cac van bang da co trong ket: khong goi API, restored 0, missing 0, failed rong", calls.length === 0 && num(again?.restored) === 0 && num(again?.missing) === 0 && (again?.failed ?? ["x"]).length === 0, `${calls.length} loi goi ${JSON.stringify(again)?.slice(0, 120)}`);
const empty = await R.recoverIssued([], issuer, deps);
check("danh sach rong: khong goi API, ket qua 0/0/[]", calls.length === 0 && num(empty?.restored) === 0 && num(empty?.missing) === 0 && (empty?.failed ?? ["x"]).length === 0, JSON.stringify(empty));
finish();
