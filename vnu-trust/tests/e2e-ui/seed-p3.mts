// Gieo du lieu cho pha 3 (90.6): N van bang that (ky + niem phong that) cho mot holder, do mot issuer that cap.
//   tsx tests/e2e-ui/seed-p3.mts '{"issuerWords":"...","holderWords":"...","n":45,"startIndex":1000,"tag":"A"}'
// In ra JSON { sql, chain:{issuer,root,vcType,indices}, ids:[...] }.
// - sql: INSERT vao credentials + vc_envelopes (hop thu mu that: inbox_tag/ack_hash do sealForInbox tinh).
// - chain: tham so cho POST /v1/__seed cua fullnode gia (goc + chi so 'used').
// Tu kiem: moi van bang duoc cat thu vao ket bo nho cua holder (vault.put chay checkCredential + Merkle),
// nen du lieu gieo khong the sai dinh dang ma van "dat".
import { privateKeyFromMnemonic } from "../../frontend/src/lib/mnemonic";
import { ed25519 } from "../../frontend/node_modules/@noble/curves/ed25519.js";
import { sha3_256 } from "../../frontend/node_modules/@noble/hashes/sha3.js";
import { sha3_256Hex, addressFromPublicKeyHex, canonicalize, signMessage } from "../../frontend/src/lib/wallet";
import { createProof } from "../../frontend/src/lib/dataIntegrity";
import { sealForInbox } from "../../frontend/src/lib/vcCrypto";
import { vcIdHash } from "../../frontend/src/lib/vcid";
import { buildTree, leafOf } from "../../frontend/src/lib/merkle";
import { openVault, memoryVaultStore } from "../../frontend/src/lib/vault";

const a = JSON.parse(process.argv[2]);
const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const mk = (words: string) => {
  const priv = privateKeyFromMnemonic(words); const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0])));
  void addressFromPublicKeyHex;
  return { address, publicKeyHex: hex(pub), did: `did:vnu:${address}`, role: "holder", label: "", keyPair: { privateKey: priv, publicKeyHex: hex(pub), address } } as any;
};
const issuer = mk(a.issuerWords), holder = mk(a.holderWords);
const VC_TYPE = 16, N: number = a.n, START: number = a.startIndex ?? 0;
const q = (s: string) => "'" + s.replace(/'/g, "''") + "'";
const vault = openVault(holder, memoryVaultStore());
const API = "http://localhost:4181/api";
const built: any[] = [];
for (let i = 0; i < N; i++) {
  const vcId = `urn:uuid:${crypto.randomUUID()}`;
  const idx = START + i;
  const issuedAt = new Date(Date.now() - (N - i) * 1000).toISOString();
  const entry = (purpose: string) => ({ id: `${API}/status/${issuer.address}/${purpose}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: purpose, statusListIndex: String(idx), statusListCredential: `${API}/status/${issuer.address}/${purpose}` });
  const vc = {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: vcId, type: ["VerifiableCredential", "VNUMicroCredential"], issuer: issuer.did, validFrom: issuedAt,
    credentialSubject: { id: holder.did, "vnu:fullName": "Nguoi Hoc P3", "vnu:certificateName": `P3-${a.tag}-${String(i).padStart(3, "0")}`, "vnu:result": "Dat" },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
  // Như vcBuild.buildCredential (không import được dưới tsx: backend.ts dùng import.meta.env): contentHash trên VC
  // CHƯA proof, bản niêm phong mang proof Data Integrity, proofValue = proof.proofValue.
  const contentHash = sha3_256Hex(vc);
  // 123 (E1): `legacyLast` => van bang CUOI (moi nhat) la dang CU: khong co proof nhung, chu ky Ed25519 hex tach roi (signMessage tren canonicalize(vc)),
  // de e2e co duong cu ben canh duong Data Integrity (nhan 'Dạng chữ ký').
  const legacy = a.legacyLast === true && i === N - 1;
  const secured = legacy ? vc : createProof(vc, { wallet: issuer, purpose: "assertionMethod", created: issuedAt });
  const proofValue = legacy ? signMessage(issuer, canonicalize(vc)) : (secured.proof as { proofValue: string }).proofValue;
  const sealed = await sealForInbox(secured, vcIdHash(vcId), [
    { address: holder.address, role: "holder", ed25519PubHex: holder.publicKeyHex },
    { address: issuer.address, role: "issuer", ed25519PubHex: issuer.publicKeyHex },
  ]);
  built.push({ vcId, idx, issuedAt, vc, contentHash, proofValue, sealed, legacy });
}
const { root, proofs } = buildTree(built.map((b) => leafOf(b.contentHash)));
const rows: string[] = [
  // v3: credentials.merkle_root tham chieu vc_batches (khoa ngoai); dai chi so cua lo = [START, START+N)
  `INSERT INTO vc_batches (merkle_root, issuer_address, issuer_did, vc_type, start_index, item_count, anchor_tx_hash, anchored_at) VALUES (${q(root)}, ${q(issuer.address)}, ${q(issuer.did)}, ${VC_TYPE}, ${START}, ${N}, '0x' || repeat('ab', 32), now());`,
];
for (let i = 0; i < built.length; i++) {
  const b = built[i];
  // tu kiem: cat vao ket bo nho cua holder (checkCredential + verifyProof)
  await vault.put("holder", b.vcId, b.sealed.envelope, {
    issuerAddress: issuer.address, issuerDid: issuer.did, holderDid: holder.did, holderAddress: holder.address,
    vcType: VC_TYPE, issuedAt: b.issuedAt, expiresAt: null, statusIndex: b.idx, merkleRoot: root, merkleProof: proofs[i]!,
    contentHash: b.contentHash, proofValue: b.proofValue, anchorTxHash: "0x" + "ab".repeat(32),
  });
  rows.push(
    `INSERT INTO credentials (vc_id, issuer_did, issuer_address, vc_type, content_hash, proof_value, status, issued_at, tx_hash, status_index, merkle_root, merkle_proof, anchor_tx_hash) VALUES (${q(b.vcId)}, ${q(issuer.did)}, ${q(issuer.address)}, ${VC_TYPE}, ${q(b.contentHash)}, ${q(b.proofValue)}, 'active', ${q(b.issuedAt)}, ${q("0x" + "ab".repeat(32))}, ${b.idx}, ${q(root)}, ${q(JSON.stringify(proofs[i]))}::jsonb, ${q("0x" + "ab".repeat(32))});`,
    `INSERT INTO vc_envelopes (vc_id, envelope, inbox_tag, ack_hash) VALUES (${q(b.vcId)}, ${q(JSON.stringify(b.sealed.envelope))}::jsonb, ${q(b.sealed.inboxTag)}, ${q(b.sealed.ackHash)});`,
  );
}
process.stdout.write(JSON.stringify({ sql: rows.join("\n"), chain: { issuer: issuer.address, root, vcType: VC_TYPE, indices: built.map((b) => b.idx) }, ids: built.map((b) => b.vcId), legacyId: built.find((b) => b.legacy)?.vcId ?? null, holder: holder.address }));
