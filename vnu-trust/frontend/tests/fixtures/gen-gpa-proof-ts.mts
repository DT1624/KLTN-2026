// Lập tệp bằng chứng bằng gpaProof.ts để bản cài Python kiểm (gen-gpa-proof-vectors.py verify). Ngẫu nhiên: chỉ chạy lại khi
// đổi giao thức.  cd frontend && ../tests/node_modules/.bin/tsx tests/fixtures/gen-gpa-proof-ts.mts > tests/fixtures/gpa-proof-ts-vectors.json
import { ristretto255, ristretto255_hasher } from "@noble/curves/ed25519";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import { commitGpa, proveGpaAtLeast } from "../../src/lib/gpaProof";

const H = ristretto255_hasher.hashToCurve(utf8ToBytes("vnu-trust/gpa-commit/v1/H"), { DST: "vnu-trust/gpa-commit/v1/H-ristretto255" });
const ctx = { contentHash: "0x" + "ef".repeat(32), vcId: "urn:uuid:ts-1", aud: "did:vnu:0x" + "33".repeat(32), nonce: "mã một lần" };
const cases = [[342, 320], [320, 320], [0, 0], [400, 0], [400, 400], [307, 307]].map(([g, t]) => {
  const c = commitGpa(g!);
  return { name: `ts g=${g} t=${t}`, g, r: c.r, t, ctx, commit: c.commit, proof: proveGpaAtLeast({ g: g!, r: c.r, t: t!, ctx }) };
});
console.log(JSON.stringify({ G: bytesToHex(ristretto255.Point.BASE.toBytes()), H: bytesToHex((H as unknown as typeof ristretto255.Point.BASE).toBytes()), cases }, null, 1));
