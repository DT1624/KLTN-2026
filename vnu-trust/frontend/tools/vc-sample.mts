// Sinh van bang mau CO MUOI (Doan ma 3.2 khoa luan) bang chinh ma cap cua giao dien (buildCredential that), khoa thu, khong neo.
//   cd frontend && ../tests/node_modules/.bin/tsx tools/vc-sample.mts > <out.json>
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, type UnlockedWallet } from "../src/lib/wallet";
import { buildCredential, emptyRecipient } from "../src/lib/vcBuild";
import { verifyProof } from "../src/lib/dataIntegrity";
import { getBackend } from "../src/lib/backend";
// URL dải bit như bản build production (VITE_API_GO_URL), để ví dụ giống văn bằng thật.
getBackend().base = "https://vnu-trust-go.onrender.com/api";
(globalThis as any).location ??= { origin: "https://vnu-trust-go.onrender.com" };
function mk(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pub);
  return { address, publicKeyHex: pub, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pub, address } } as UnlockedWallet;
}
const issuer = mk("issuer"), holder = mk("holder");
const form = { ...emptyRecipient(), holderAddress: holder.address, holderDid: holder.did, fullName: "Nguyễn Văn A", dateOfBirth: "2004-03-15",
  studentId: "22020101", major: "Khoa học máy tính", faculty: "Trường Đại học Công nghệ", year: "2026", classification: "Giỏi" };
const b = buildCredential(issuer, 1, form, 4097, "", null);
const ok = await verifyProof(b.vc, issuer.publicKeyHex, { purpose: "assertionMethod", controllerDid: issuer.did });
if ((ok as any).ok !== true) throw new Error("chu ky khong dat");
console.log(JSON.stringify(b.vc, null, 2));
console.error("contentHash", b.contentHash, "chu ky DI dat");
