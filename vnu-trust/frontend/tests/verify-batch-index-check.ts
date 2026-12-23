// Gói v3: phép "Chỉ số trạng thái hợp lệ" = chỉ số nằm trong DẢI [start, start+count) của lô đã neo (hợp đồng v3 đã bỏ get_root_indices).
//   ../tests/node_modules/.bin/tsx tests/verify-batch-index-check.ts
// verifyPayload + chainViews() THẬT (bundle bằng esbuild) nối fullnode GIẢ CÓ TRẠNG THÁI ở mức fetch (frontend/tests/support/fake-views-v3.ts, chainReply:
// trả JSON đúng dạng chuỗi như tests/fixtures/v3-chain). Kỳ vọng KHÔNG lấy từ sản phẩm: quét mọi lời gọi /view mà fullnode giả nhận được
// (tên hàm + đối số) để chứng minh fullnode không thấy chỉ số văn bằng, và đếm lời gọi theo công thức ⌈m/16⌉.
import { buildSync } from "esbuild";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { chainReply, newBatch, newIssuer, newWorld, rootKeyOf, type FakeWorld } from "./support/fake-views-v3";

const here = dirname(fileURLToPath(import.meta.url));
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();

let world: FakeWorld = newWorld();
let calls: Array<{ fn: string; args: unknown[] }> = [];
type Mode = "ok" | "http500" | "scalar" | "junk";
let mode: Mode = "ok";
const base = "http://127.0.0.1:4096/v1";
const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: any, init?: any) => {
  const url = String(input?.url ?? input);
  if (!url.startsWith(base)) return realFetch(input, init);
  const b = JSON.parse(String(init?.body)) as { function: string; arguments: unknown[] };
  calls.push({ fn: b.function.split("::").slice(1).join("::"), args: b.arguments });
  if (mode === "http500") return new Response(JSON.stringify({ message: "loi gia lap" }), { status: 500 });
  if (mode === "scalar") return new Response(JSON.stringify(["123"]), { status: 200 });
  if (mode === "junk") return new Response(JSON.stringify([{ roots: "x", issuers: 1 }]), { status: 200 });
  const j = await chainReply(world, b.function, b.arguments);
  return new Response(JSON.stringify(j ?? { message: "khong co" }), { status: j ? 200 : 404 });
}) as typeof fetch;

const bundled = buildSync({
  entryPoints: [resolve(here, "../src/lib/verify.ts")], bundle: true, format: "esm", platform: "node", write: false,
  define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: base, VITE_CHAIN_FAUCET: base, VITE_CONTRACT_ADDRESS: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01" }) },
}).outputFiles[0].text;
const V = (await import("data:text/javascript;base64," + Buffer.from(bundled).toString("base64"))) as Record<string, any>;

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};

function mkWallet(): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role: "issuer", label: "x", keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
const buildVc = (issuer: UnlockedWallet, holderDid: string, idx: number) => {
  const list = (p: string) => `https://api.example.test/api/status/${issuer.address}/${p}`;
  const entry = (p: "revocation" | "suspension") => ({ id: `${list(p)}#${idx}`, type: "BitstringStatusListEntry", statusPurpose: p, statusListIndex: String(idx), statusListCredential: list(p) });
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", { vnu: "https://vnu.edu.vn/credentials/v2#" }],
    id: `urn:uuid:${crypto.randomUUID()}`, type: ["VerifiableCredential", "VNUDegreeCredential"], issuer: issuer.did,
    validFrom: iso(NOW - 86_400_000),
    credentialSubject: { id: holderDid, "vnu:fullName": "Nguyen Van A", "vnu:major": "CNTT", "vnu:studentId": "22028334" },
    credentialStatus: [entry("revocation"), entry("suspension")],
  };
};
const IDX_NAME = "Chỉ số trạng thái hợp lệ";
const START = 1234, IDXS = [START, START + 1, START + 2]; // lô liên tục 1234..1236
interface Built { payload: any; vcs: any[]; issuer: UnlockedWallet; root: string; holder: UnlockedWallet }
/** Một lô của một đơn vị, văn bằng ở IDXS; trên chuỗi lô là [start, start+count). */
function setup(start = START, count = 3): Built {
  world = newWorld(); calls = []; mode = "ok"; V.resetChainBreaker();
  const issuer = mkWallet(), holder = mkWallet();
  const vcs = IDXS.map((i) => buildVc(issuer, holder.did, i));
  const { root, proofs } = buildTree(vcs.map((v) => leafOf(sha3_256Hex(v))));
  world.batches.set(rootKeyOf(root), newBatch({ issuer: issuer.address, vcType: 1, start, count }));
  world.issuers.set(issuer.address, newIssuer());
  const evidence = vcs.map((v, k) => ({ vcId: v.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: IDXS[k], merkleRoot: root, merkleProof: proofs[k]!, proofValue: signMessage(issuer, canonicalize(v)) }));
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW) };
  const payload = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };
  return { payload, vcs, issuer, root, holder };
}
const verify = async (payload: any) => V.verifyPayload(payload, V.chainViews(), NOW) as Promise<{ overallValid: boolean | null; checks: any[] }>;
const idxChecks = (r: any) => r.checks.filter((c: any) => c.name === IDX_NAME);
const cnt = (fn: string) => calls.filter((c) => c.fn === fn).length;
const FORBIDDEN = ["get_status", "get_status_list", "has_active_did", "is_active_issuer", "get_root", "get_root_indices", "index_in_root", "get_info", "get_role"];

try {
  // ---------- W1. hợp lệ: 3 văn bằng cùng gốc, lô liên tục ----------
  {
    const b = setup(); const r = await verify(b.payload);
    const c = idxChecks(r);
    check("W1 3 văn bằng cùng gốc, chỉ số trong dải ⇒ 3 phép 'Chỉ số trạng thái hợp lệ' (validity, không advisory), đều passed=true",
      c.length === 3 && c.every((x: any) => x.group === "validity" && x.advisory !== true && x.passed === true), JSON.stringify(c));
    check("W1 hợp lệ ⇒ overallValid=true", r.overallValid === true, String(r.overallValid));
    check("W1 ĐÚNG 1 lời gọi tới fullnode (get_verify_bundle_multi) cho 3 văn bằng cùng gốc", calls.length === 1 && calls[0]!.fn === "verifier_view::get_verify_bundle_multi", JSON.stringify(calls.map((c) => c.fn)));
    check("W1 lời gọi mang đúng 2 đối số: địa chỉ người giữ + danh sách gốc (đúng 1 gốc), không chỉ số", calls[0]!.args.length === 2 && calls[0]!.args[0] === b.holder.address && JSON.stringify(calls[0]!.args[1]) === JSON.stringify([b.root]), JSON.stringify(calls[0]));
    const leaks = calls.filter((c) => JSON.stringify(c.args).match(new RegExp(IDXS.join("|"))));
    check("W1 KHÔNG lời gọi /view nào mang chỉ số văn bằng (1234/1235/1236) trong đối số, dưới bất kỳ dạng nào", leaks.length === 0, JSON.stringify(leaks));
    check("W1 không gọi hàm v2 nào (get_status, get_status_list, has_active_did, is_active_issuer, get_root, get_root_indices, get_info, get_role)", FORBIDDEN.every((f) => !calls.some((c) => c.fn.endsWith("::" + f) || c.fn === f)), JSON.stringify(calls.map((c) => c.fn)));
  }

  // ---------- W2. biên lô: start=4, count=3 ⇒ trong dải: 4,5,6; ngoài: 3, 7 ----------
  for (const [i, want] of [[3, false], [4, true], [5, true], [6, true], [7, false]] as const) {
    const issuer = mkWallet(), holder = mkWallet();
    world = newWorld(); calls = []; mode = "ok"; V.resetChainBreaker();
    const vc = buildVc(issuer, holder.did, i);
    const t = buildTree([leafOf(sha3_256Hex(vc))]);
    world.batches.set(rootKeyOf(t.root), newBatch({ issuer: issuer.address, vcType: 1, start: 4, count: 3 }));
    world.issuers.set(issuer.address, newIssuer());
    const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [vc], created: iso(NOW) };
    const ev = [{ vcId: vc.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: i, merkleRoot: t.root, merkleProof: t.proofs[0]!, proofValue: signMessage(issuer, canonicalize(vc)) }];
    const r = await verify({ v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence: ev });
    const c = idxChecks(r)[0];
    check(`W2 lô start=4 count=3, chỉ số ${i} ${want ? "TRONG" : "NGOÀI"} dải ⇒ phép chỉ số passed=${want}; overallValid=${want ? "true" : "false"}`,
      c?.passed === want && r.overallValid === want, `${JSON.stringify(c)} overall=${r.overallValid}`);
  }

  // ---------- W3. chuỗi lỗi / trả sai dạng ⇒ không đạt ----------
  for (const [label, how] of [["HTTP 500", "http500"], ["trả không phải gói (mảng 1 chuỗi)", "scalar"], ["gói thiếu trường (roots/issuers sai kiểu)", "junk"]] as const) {
    const b = setup(); mode = how as Mode;
    const r = await verify(b.payload); const c = idxChecks(r);
    check(`W3 get_verify_bundle_multi ${label} ⇒ mọi phép chỉ số passed khác true, overallValid khác true`, c.length === 3 && c.every((x: any) => x.passed !== true) && r.overallValid !== true, `overall=${r.overallValid} ${JSON.stringify(c.map((x: any) => x.passed))}`);
    check(`W3 get_verify_bundle_multi ${label} ⇒ không phép nào bị chuyển thành false chỉ vì chuỗi lỗi`, r.checks.filter((x: any) => x.passed === false).length === 0, JSON.stringify(r.checks.filter((x: any) => x.passed === false).map((x: any) => x.name)));
  }

  // ---------- W4. tấn công M-1/B2: lá cũ neo lại vào gốc mới có dải khác ----------
  {
    const b = setup();
    const extra = leafOf("0x" + "ef".repeat(32));
    const r2 = buildTree([leafOf(sha3_256Hex(b.vcs[0])), extra]);
    const ev0 = { ...b.payload.evidence[0], merkleRoot: r2.root, merkleProof: r2.proofs[0] };
    const vp = { ...b.payload.vp, verifiableCredential: [b.vcs[0]] };
    const payload = { ...b.payload, vp, evidence: [ev0], holderProof: signMessage(b.holder, canonicalize(vp)) };
    world.batches.set(rootKeyOf(r2.root), newBatch({ issuer: b.issuer.address, vcType: 1, start: 9999, count: 2 })); // R2 là lô khác: 9999..10000
    calls = [];
    const r = await verify(payload);
    const failed = r.checks.filter((x: any) => x.passed === false && !x.advisory);
    check("W4 lá cũ neo lại vào gốc mới (dải 9999..10000, chỉ số văn bằng 1234 ngoài) ⇒ overallValid=false", r.overallValid === false, String(r.overallValid));
    check("W4 hỏng ĐÚNG phép 'Chỉ số trạng thái hợp lệ' (Merkle, chữ ký, gốc đều đạt)", failed.length === 1 && failed[0].name === IDX_NAME, JSON.stringify(failed.map((x: any) => x.name)));
    check("W4 gốc R2 được hỏi trong ĐÚNG 1 lời gọi gói gọn", cnt("verifier_view::get_verify_bundle_multi") === 1 && calls.length === 1, JSON.stringify(calls.map((c) => c.fn)));
  }

  // ---------- W5. nhiều gốc ----------
  {
    const b = setup();
    const vc2 = buildVc(b.issuer, b.holder.did, 2222);
    const t2 = buildTree([leafOf(sha3_256Hex(vc2))]);
    world.batches.set(rootKeyOf(t2.root), newBatch({ issuer: b.issuer.address, vcType: 1, start: 2222, count: 1 }));
    const vp = { ...b.payload.vp, verifiableCredential: [...b.vcs, vc2] };
    const ev2 = { vcId: vc2.id, issuerAddress: b.issuer.address, issuerPublicKeyHex: b.issuer.publicKeyHex, vcType: 1, statusIndex: 2222, merkleRoot: t2.root, merkleProof: t2.proofs[0]!, proofValue: signMessage(b.issuer, canonicalize(vc2)) };
    const payload = { ...b.payload, vp, evidence: [...b.payload.evidence, ev2], holderProof: signMessage(b.holder, canonicalize(vp)) };
    calls = [];
    const r = await verify(payload);
    check("W5 4 văn bằng thuộc 2 gốc ⇒ ĐÚNG 1 lời gọi gói gọn (2 gốc <= 16), mang đủ 2 gốc, hợp lệ",
      cnt("verifier_view::get_verify_bundle_multi") === 1 && calls.length === 1 && (calls[0]!.args[1] as string[]).length === 2 && r.overallValid === true, `calls=${calls.length} overall=${r.overallValid}`);
  }

  // ---------- W6. verify.ts tự gom theo gốc (không dựa vào đệm của chain.ts): bọc views bằng bộ đếm ----------
  {
    const b = setup();
    let n = 0; const args: unknown[][] = [];
    const real = V.chainViews();
    const counting = { ...real, getBundleMulti: (h: string, roots: string[]) => { n++; args.push([h, roots]); return real.getBundleMulti(h, roots); } };
    const r = await V.verifyPayload(b.payload, counting, NOW) as { overallValid: boolean | null };
    check("W6 verify.ts gom theo gốc: 3 văn bằng cùng gốc ⇒ views.getBundleMulti gọi ĐÚNG 1 lần (không dựa vào đệm của chain.ts)", n === 1 && r.overallValid === true, `n=${n} overall=${r.overallValid}`);
    check("W6 lần gọi duy nhất mang địa chỉ người giữ (chuẩn hoá) và đúng 1 gốc, không chỉ số", args.length === 1 && args[0]![0] === b.holder.address && JSON.stringify(args[0]![1]) === JSON.stringify([b.root]), JSON.stringify(args));
  }

  // ---------- W7. gốc sai dạng ⇒ không gửi gốc đó lên chuỗi ----------
  {
    const b = setup(); const p = JSON.parse(JSON.stringify(b.payload));
    p.evidence = p.evidence.map((e: any) => ({ ...e, merkleRoot: "xyz" + e.merkleRoot.slice(3) }));
    calls = [];
    const r = await verify(p);
    const sent = calls.flatMap((c) => (Array.isArray(c.args[1]) ? (c.args[1] as string[]) : []));
    check("W7 gốc Merkle sai dạng (không phải 0x + 64 hex) ⇒ không gốc nào được gửi lên chuỗi; kết luận không đạt", sent.length === 0 && r.overallValid !== true, `sent=${JSON.stringify(sent)} overall=${r.overallValid}`);
  }
} catch (e) { console.log("LOI  ngoai le:", (e as Error)?.stack ?? e); fail++; }
globalThis.fetch = realFetch;
console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
