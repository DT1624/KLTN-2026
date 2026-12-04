// TASK 96.2: chuoi bi chan (fetch toi fullnode nem "Failed to fetch" NGAY) => xac minh phai ket luan nhanh.
//   ../backend/node_modules/.bin/tsx scripts/verify-chaindown-check.ts
// Dac ta MOI (live-check 96.1, ca chain-down: giao dien dung nhung mat 16,47 s; truoc do 1,9 s):
//  - loi mang den nhanh => moi view thu lai 300+700+1500 ms; nhieu tang view noi tiep nhan thoi gian len.
//  - KHONG duoc bo thu lai loi mang (429 cua nut cong khai khong co CORS nen trinh duyet thay nhu loi mang),
//    nen co ca doi chung: 429 hai lan roi thanh cong => van dat.
//  - Yeu cau: chuoi chan => overallValid != true (khong bao gio dat), tong thoi gian <= 4 s,
//    so loi goi fetch toi fullnode <= MAX_FETCH (ghi so do thuc te o duoi).
// Fullnode gia co trang thai o muc fetch (globalThis.fetch bi thay), khong goi mang that.
import { ed25519 } from "@noble/curves/ed25519";
import { buildSync } from "esbuild";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import type { ChainViews, ClientReport } from "../src/lib/verify";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};
const here = dirname(fileURLToPath(import.meta.url));
// Nguong. MAX_FETCH: MAX_INFLIGHT(3) x 4 lan thu (1 + 3 thu lai) + so view con lai; do thuc te tren ban cu: xem log.
const MAX_MS = 4000;
const MAX_FETCH = 3 * 4 + 6;

function mkWallet(role: "issuer" | "holder"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } };
}
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();

const issuer = mkWallet("issuer"), holder = mkWallet("holder");
const idx = 5;
const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
const entry = (p: "revocation" | "suspension") => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
const vc = {
  "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
  id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
  validFrom: iso(NOW - 86_400_000),
  credentialSubject: { id: holder.did, "vnu:fullName": "Nguyen Van A", "vnu:major": "CNTT", "vnu:studentId": "22028334" },
  credentialStatus: [entry("revocation"), entry("suspension")],
};
const { root, proofs } = buildTree([leafOf(sha3_256Hex(vc))]);
const evidence = [{ vcId: vc.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: idx, merkleRoot: root, merkleProof: proofs[0]!, proofValue: signMessage(issuer, canonicalize(vc)) }];
const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [vc], created: iso(NOW) };
const payload: any = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };

// ---- fullnode gia o muc fetch ----
const base = "http://127.0.0.1:4094/v1";
const realFetch = globalThis.fetch;
const st = { mode: "down" as "down" | "ok" | "first2-429" | "slow-first" | "fail-first4", calls: 0, per: new Map<string, number>() };
const resetFake = (mode: typeof st.mode) => { st.mode = mode; st.calls = 0; st.per = new Map(); };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
globalThis.fetch = (async (input: any, init?: any) => {
  const url = String(input?.url ?? input);
  if (!url.startsWith(base)) return realFetch(input, init);
  st.calls++;
  if (st.mode === "down") throw new TypeError("Failed to fetch");
  // Ca bien (a): loi goi dau treo 2,3 s roi loi (nut treo); cac loi goi sau loi NGAY.
  if (st.mode === "slow-first") { if (st.calls <= 1) await new Promise((ok) => setTimeout(ok, 2300)); throw new TypeError("Failed to fetch"); }
  // Ca bien (b): bon loi goi dau loi NGAY (het luot thu cua mot ham), tu loi goi thu 5 nut hoi lai.
  if (st.mode === "fail-first4" && st.calls <= 4) throw new TypeError("Failed to fetch");
  let fn = "", args: unknown[] = [];
  try { const b = JSON.parse(String(init?.body)); fn = String(b.function ?? ""); args = b.arguments ?? []; } catch { /* bo qua */ }
  const n = (st.per.get(fn) ?? 0) + 1; st.per.set(fn, n);
  if (st.mode === "first2-429" && n <= 2) return json(429, { message: "rate limited" });
  if (/::get_root$/.test(fn)) return json(200, [true, issuer.address, "1", "0", "0", false]);
  if (/get_root_indices$/.test(fn)) return json(200, [[String(idx)]]);
  if (/get_status_list$/.test(fn)) {
    const bytes = new Uint8Array(16384);
    if (args[1] === 2) bytes[idx >> 3] |= 0x80 >> (idx & 7); // chi bit "used"
    return json(200, ["0x" + Buffer.from(bytes).toString("hex")]);
  }
  return json(200, [true]); // has_active_did / is_active_issuer
}) as typeof fetch;

const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/verify.ts")], bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: base, VITE_CHAIN_FAUCET: base, VITE_CONTRACT_ADDRESS: "0x162ce175219a893486017e7f6cb62ac8907a15afb07b304238a02b34ea94541e" }) },
}).outputFiles[0].text;
const V = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as {
  chainViews: () => ChainViews; verifyPayload: (p: unknown, v: ChainViews, now?: number) => Promise<ClientReport>;
};

try {
  // doi chung: fullnode gia khoe => dat (neu khong, hai ca sau khong co y nghia)
  resetFake("ok");
  { const r = await V.verifyPayload(payload, V.chainViews(), NOW);
    check("nen: fullnode gia khoe => overallValid=true", r.overallValid === true, JSON.stringify(r.checks.filter((c) => c.passed !== true))); }

  // chuoi chan: fetch nem TypeError NGAY
  resetFake("down");
  const t0 = Date.now();
  const r = await V.verifyPayload(payload, V.chainViews(), NOW);
  const ms = Date.now() - t0;
  console.log(`DO   chuoi chan: ${ms} ms, ${st.calls} loi goi fetch, overallValid=${r.overallValid}`);
  check("chuoi chan: ket luan KHONG dat (overallValid !== true)", r.overallValid !== true, `overallValid=${r.overallValid}`);
  const chainDep = ["DID người giữ còn hoạt động", "Gốc Merkle có trên chuỗi", "Gốc Merkle do đúng đơn vị cấp neo", "Loại văn bằng khớp loại đã neo",
    "DID đơn vị cấp còn hoạt động", "Đơn vị cấp còn được tin cậy", "Gốc Merkle chưa bị thu hồi", "Chỉ số trạng thái đã được cấp",
    "Văn bằng chưa bị thu hồi", "Văn bằng không bị tạm ngưng", "Chỉ số thuộc đúng lô đã neo"];
  const fakePass = r.checks.filter((c) => chainDep.includes(c.name) && c.passed === true);
  check("chuoi chan: moi phep phu thuoc chuoi (hieu luc / don vi cap) deu KHONG dat (null/false)", fakePass.length === 0 && chainDep.every((n) => r.checks.some((c) => c.name === n)), JSON.stringify(fakePass.map((c) => c.name)));
  check("chuoi chan: co it nhat mot phep passed=null (khong kiem duoc)", r.checks.some((c) => c.passed === null), "khong co phep null nao");
  check(`chuoi chan: tong thoi gian <= ${MAX_MS} ms`, ms <= MAX_MS, `${ms} ms`);
  check(`chuoi chan: so loi goi fetch toi fullnode <= ${MAX_FETCH}`, st.calls <= MAX_FETCH, `${st.calls} loi goi`);

  // doi chung: 429 hai lan dau moi ham => van phai dat (khong duoc bo thu lai)
  resetFake("first2-429");
  const t1 = Date.now();
  const r2 = await V.verifyPayload(payload, V.chainViews(), NOW);
  check("429 hai lan roi thanh cong => van overallValid=true (con thu lai)", r2.overallValid === true, `overallValid=${r2.overallValid} ${JSON.stringify(r2.checks.filter((c) => c.passed !== true))}; ${Date.now() - t1} ms, ${st.calls} loi goi`);
  check("429 hai lan roi thanh cong: co thu lai that (so loi goi > so ham)", st.calls > st.per.size, `${st.calls} loi goi / ${st.per.size} ham`);

  // Ca bien (a): nut treo >2 s o cac loi goi dau => cau dao bat, cac loi goi sau KHONG thu lai.
  //   Tran tren: 2,3 s (treo) + phan con lai nhanh; neu cac loi goi sau van thu lai (300+700+1500 ms moi tang) thi vuot.
  resetFake("slow-first");
  const t2 = Date.now();
  const r3 = await V.verifyPayload(payload, V.chainViews(), NOW);
  const ms3 = Date.now() - t2;
  console.log(`DO   nut treo: ${ms3} ms, ${st.calls} loi goi fetch, overallValid=${r3.overallValid}`);
  check("nut treo: ket luan KHONG dat", r3.overallValid !== true, `overallValid=${r3.overallValid}`);
  check("nut treo: tong thoi gian <= 3600 ms (khong nhan them thoi gian thu lai)", ms3 <= 3600, `${ms3} ms`);
  check("nut treo: khong co loi goi thu lai sau khi cau dao bat (so loi goi moi view dung mot lan, <= 8)", st.calls <= 8, `${st.calls} loi goi`);

  // Ca bien (b): ham dau het luot thu (cau dao bat), nut hoi lai => loi goi sau thanh cong, cau dao tat,
  //   roi mot loi goi bi 429 hai lan van thu lai va dat (chung to cau dao da tat, khong ket).
  resetFake("fail-first4");
  const cv = V.chainViews();
  const a1 = await cv.hasActiveDid(holder.address); // 4 loi => het luot => null, cau dao bat
  check("hoi lai: loi goi dau het luot thu => null", a1 === null, String(a1));
  const callsAfterFirst = st.calls;
  const a2 = await cv.hasActiveDid(holder.address); // nut da hoi lai
  check("hoi lai: nut hoi lai => loi goi ke tiep thanh cong (true)", a2 === true, String(a2));
  check("hoi lai: loi goi ke tiep chi mot lan goi", st.calls - callsAfterFirst === 1, `${st.calls - callsAfterFirst} loi goi`);
  resetFake("first2-429");
  const a3 = await cv.isActiveIssuer(issuer.address); // 429 x2 roi thanh cong: phai thu lai (cau dao da tat)
  check("hoi lai: cau dao da tat => 429 hai lan roi thanh cong van dat (true)", a3 === true, `${a3}; ${st.calls} loi goi`);
  // Ca bien (c): lenh goi B dang NGU giua cac lan thu khi lenh goi A ket luan chuoi bi chan => B thoat ngay sau khi tinh day,
  //   khong goi them. A bat dau t=0 (4 lan goi, cau dao bat luc ~2,5-2,8 s); B bat dau t=1 s (lan goi 0,1,2 o ~1,0 / ~1,3 / ~2,0-2,2 s,
  //   roi ngu 1,5 s toi ~3,5 s: LUC DO cau dao da bat). Co dong thoat sau sleep: tong 4 + 3 = 7 lan goi; khong co: B goi them lan 4 => 8.
  resetFake("down");
  const cv2 = V.chainViews();
  const pa = cv2.hasActiveDid(holder.address);
  await new Promise((ok) => setTimeout(ok, 1000));
  const pb = cv2.isActiveIssuer(issuer.address);
  const [ra, rb] = await Promise.all([pa, pb]);
  check("ngu giua cac lan thu: ca hai lenh goi tra null", ra === null && rb === null, `${ra} ${rb}`);
  check("ngu giua cac lan thu: lenh goi dang ngu thoat ngay khi cau dao bat (tong 7 lan goi fetch, khong phai 8)", st.calls === 7, `${st.calls} lan goi`);
} catch (e: any) { console.log("LOI  ngoai le:", e?.stack ?? e); fail++; }
globalThis.fetch = realFetch;
console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
