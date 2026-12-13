// TÀI LIỆU DẢI BIT CÓ CHỮ KÝ (12/12/2026) — src/lib/statusListDoc.ts, không mạng:
//   cd frontend && ../tests/node_modules/.bin/tsx tests/status-list-doc-check.ts
// Phần KIỂM do tests/lib/external-status-verifier.mjs làm (chỉ node:crypto, node:zlib; không dùng mã của dự án).
//   V  véc-tơ Python     — tài liệu ký bằng thư viện khác: bộ kiểm bên ngoài đọc đúng từng bit (bộ kiểm tự nó đúng);
//                          dựng lại cùng đầu vào bằng thư viện giao diện phải ra đúng phần thân và cùng dải bit.
//   K  ký và kiểm        — hình dạng W3C, hạn, ttl; bên ngoài kiểm chữ ký và đọc bit ở biên, ở giữa.
//   X  từ chối           — sửa một bit, đổi hạn, khoá khác, nhầm mục đích, hết hạn: bên ngoài phải từ chối.
//   L  nhãn giao diện    — bốn trạng thái + sắp hết hạn, và lúc nào thì nhắc ký lại.
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { ed25519 } from "@noble/curves/ed25519";
import { signStatusList, signedListLabel, type SignedListState } from "../src/lib/statusListDoc";
import type { UnlockedWallet } from "../src/lib/wallet";
import { expandList, readStatus } from "../../tests/lib/external-status-verifier.mjs";

let total = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  total++;
  if (!ok) failed++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  -> ${detail}` : ""}`);
};
type Doc = Record<string, any>;
const V = JSON.parse(readFileSync(new URL("./fixtures/status-list-vector.json", import.meta.url), "utf8")) as {
  privateKeyHex: string; publicKeyHex: string; address: string; did: string; indices: number[]; doc: Doc;
};
const priv = Uint8Array.from(Buffer.from(V.privateKeyHex, "hex"));
const wallet = { address: V.address, did: V.did, keyPair: { privateKey: priv } } as unknown as UnlockedWallet;
const NOW = new Date("2026-12-12T00:00:00.000Z");
const url = V.doc.id as string;
const entry = (i: number, purpose = "revocation", list = url) => ({ statusPurpose: purpose, statusListIndex: String(i), statusListCredential: list });
const bitsOf = (set: number[]) => {
  const b = new Uint8Array(16384);
  for (const i of set) b[Math.floor(i / 8)]! += 2 ** (7 - (i % 8));
  return b;
};
const at = NOW.getTime() + 60_000;
const read = (doc: Doc, i: number, o: { key?: string; purpose?: string; now?: number } = {}): number | string => {
  try { return readStatus({ doc, publicKeyHex: o.key ?? V.publicKeyHex, entry: entry(i, o.purpose), now: o.now ?? at }); } catch (e) { return (e as Error).message; }
};
/** Không giải nén được ⇒ rỗng, để ca trượt thay vì làm văng cả bài. */
const expand = (d: Doc): Buffer => { try { return Buffer.from(expandList(d)); } catch { return Buffer.alloc(0); } };
const PROBE = [0, 1, 6, 7, 8, 9, 4094, 4095, 4096, 131070, 131071];
const wants = (doc: Doc, set: number[]) => PROBE.every((i) => read(doc, i) === (set.includes(i) ? 1 : 0));

console.log("\n=== V. véc-tơ Python ===");
check("V1 bộ kiểm bên ngoài nhận tài liệu ký bằng Python và đọc đúng từng bit", wants(V.doc, V.indices));
const signed = await signStatusList({ wallet, purpose: "revocation", bits: bitsOf(V.indices), url, now: NOW }) as Doc;
{
  const body = (d: Doc) => { const { proof, ...r } = d; const { proofValue: _v, ...p } = proof; return JSON.stringify({ ...r, credentialSubject: { ...r.credentialSubject, encodedList: "" }, p }); };
  check("V2 thư viện giao diện dựng đúng phần thân như véc-tơ", body(signed) === body(V.doc));
  check("V2 cùng dải bit sau giải nén", Buffer.compare(expand(signed), expand(V.doc)) === 0);
}

console.log("\n=== K. ký và kiểm bên ngoài ===");
check("K1 bên ngoài kiểm chữ ký và đọc đúng bit ở biên, ở giữa", wants(signed, V.indices));
check("K2 encodedList là 'u' + base64url không đệm, giải ra đúng 16.384 byte", /^u[A-Za-z0-9_-]+$/.test(signed.credentialSubject.encodedList) && expand(signed).length === 16384);
{
  // Dải bit ngẫu nhiên: không nén được, là trường hợp dài nhất; trần của dịch vụ là 24.576 ký tự.
  const rnd = new Uint8Array(16384); crypto.getRandomValues(rnd);
  const d = await signStatusList({ wallet, purpose: "revocation", bits: rnd, url, now: NOW }) as Doc;
  const n = d.credentialSubject.encodedList.length as number;
  check("K3 dải bit không nén được vẫn khứ hồi đúng và dưới trần của dịch vụ", Buffer.compare(expand(d), Buffer.from(rnd)) === 0 && n <= 24576, `${n} ký tự`);
}
{
  let msg = "";
  try { await signStatusList({ wallet, purpose: "revocation", bits: new Uint8Array(16383), url }); } catch (e) { msg = (e as Error).message; }
  check("K4 dải bit sai độ dài bị từ chối trước khi ký", msg === "Dải bit trạng thái sai độ dài", msg);
}

console.log("\n=== X. bên ngoài từ chối ===");
{
  const otherKey = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv, (x) => x ^ 1))).toString("hex");
  const cleared = { ...signed, credentialSubject: { ...signed.credentialSubject, encodedList: "u" + gzipSync(bitsOf([])).toString("base64url") } };
  check("X1 xoá bit thu hồi rồi nén lại ⇒ chữ ký sai", read(cleared, 0) === "chu ky sai");
  check("X2 kéo dài validUntil ⇒ chữ ký sai", read({ ...signed, validUntil: "2027-12-26T00:00:00.000Z" }, 0) === "chu ky sai");
  check("X3 khoá của người khác ⇒ chữ ký sai", read(signed, 0, { key: otherKey }) === "chu ky sai");
  check("X4 dùng danh sách thu hồi cho mục tạm ngưng ⇒ sai statusPurpose", read(signed, 0, { purpose: "suspension" }) === "sai statusPurpose");
  check("X5 sau 14 ngày ⇒ ngoài thời hạn, trước đó một giây thì còn hạn", read(signed, 0, { now: NOW.getTime() + 14 * 86_400_000 }) === "ngoai thoi han" && read(signed, 0, { now: NOW.getTime() + 14 * 86_400_000 - 1000 }) === 1);
}

console.log("\n=== L. nhãn giao diện ===");
{
  const s = (state: SignedListState["state"], left = 10): SignedListState => ({ purpose: "revocation", state, validFrom: null, validUntil: new Date(at + left * 86_400_000).toISOString() });
  const is = (x: SignedListState, text: string, resign: boolean, tone: string) => { const l = signedListLabel(x, at); return l.text === text && l.resign === resign && l.tone === tone; };
  check("L1 chưa có bản ký: không nhắc", is(s("none"), "Chưa có bản ký", false, "muted"));
  check("L2 đang khớp: không nhắc", is(s("current"), "Đang khớp chuỗi", false, "ok"));
  check("L3 lỗi thời: nhắc ký lại", is(s("stale"), "Đã lỗi thời", true, "warn"));
  check("L4 hết hạn: nhắc ký lại", is(s("expired", -1), "Đã hết hạn", true, "warn"));
  check("L5 còn đúng 3 ngày: sắp hết hạn; còn hơn 3 ngày: chưa nhắc", is(s("current", 3), "Sắp hết hạn", true, "warn") && is(s("current", 3.01), "Đang khớp chuỗi", false, "ok"));
}

console.log(`\n${failed ? "FAIL" : "ĐẠT"}: ${total - failed}/${total}`);
process.exit(failed ? 1 : 0);
