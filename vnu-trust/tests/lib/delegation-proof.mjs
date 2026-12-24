// Ky chung thu uy quyen (eddsa-jcs-2022) bang CHINH ma ky cua giao dien (frontend/src/lib/dataIntegrity.ts).
import { ed25519 } from "@noble/curves/ed25519";
import { tsImport } from "tsx/esm/api";

const { createProof } = await tsImport("../../frontend/src/lib/dataIntegrity.ts", import.meta.url);

/** `actor` = { did, priv: Uint8Array }. Khoa trong verificationMethod la did:key nhu buildApprovalVc. */
export function signDelegation(doc, actor) {
  const publicKeyHex = "0x" + Buffer.from(ed25519.getPublicKey(actor.priv)).toString("hex");
  const wallet = { did: actor.did, publicKeyHex, keyPair: { privateKey: actor.priv, publicKeyHex } };
  const unsigned = { ...doc, issuer: doc.issuer ?? actor.did };
  return createProof(unsigned, { wallet, purpose: "assertionMethod", created: "2026-12-05T00:00:00.000Z", vmDidKey: true });
}
