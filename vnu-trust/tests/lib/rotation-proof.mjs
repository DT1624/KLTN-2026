// Thong diep hai khoa cung ky khi doi khoa (docs/DESIGN_KEY_ROTATION.md muc 1), cai dat doc lap voi frontend/src/lib/keyRotation.ts.
// Nut that chap nhan (scripts/localnet.sh check-rotation); vector: frontend/tests/fixtures/rotation-proof-vector.json.
const unhex = (h) => Buffer.from(String(h).replace(/^0x/, "").padStart(64, "0"), "hex");

export function rotationProof({ sequence, address, authKey, newPublicKeyHex }) {
  const seq = Buffer.alloc(8);
  seq.writeBigUInt64LE(BigInt(sequence));
  const bytes = (b) => [b.length, ...b]; // ULEB128 mot byte: moi do dai o day < 128
  return Uint8Array.from([
    ...unhex("1"), ...bytes(Buffer.from("account")), ...bytes(Buffer.from("RotationProofChallenge")),
    ...seq, ...unhex(address), ...unhex(authKey), ...bytes(unhex(newPublicKeyHex)),
  ]);
}
