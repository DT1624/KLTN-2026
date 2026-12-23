// Gói v3, bộ xác minh trong trình duyệt (src/lib/verify.ts) và trạng thái văn bằng trong két (pages/Holder.tsx):
//   ../tests/node_modules/.bin/tsx tests/verify-v3-check.ts
// Chuỗi giả CÓ TRẠNG THÁI và ĐẾM lời gọi (frontend/tests/support/fake-views-v3.ts): giới hạn hợp đồng áp như thật (> 16 gốc / gói gọn, > 64 gốc / lời gọi
// trạng thái ⇒ abort 4005 ⇒ null). Dữ liệu ký là thật (ed25519 thật, cây Merkle thật). Kỳ vọng tính tay từ đặc tả:
//   - m lô khác nhau ⇒ ⌈m/16⌉ lời gọi get_verify_bundle_multi, KHÔNG phụ thuộc số văn bằng mỗi lô; verify không bao giờ gọi
//     get_status / getStatusList / hasActiveDid / getBatchStatus.
//   - m lô ở két ⇒ ⌈m/64⌉ lời gọi get_batch_status.
//   - lô sai dạng / cụm lỗi ⇒ null ⇒ không bao giờ "đạt".
import { buildSync } from "esbuild";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519";
import { addressFromPublicKeyHex, canonicalize, sha3_256Hex, signMessage, type UnlockedWallet } from "../src/lib/wallet";
import { buildTree, leafOf } from "../src/lib/merkle";
import { BUNDLE_CHUNK, verifyPayload, type ChainViews, type ClientReport } from "../src/lib/verify";
import { countCalls, fakeViews, newBatch, newIssuer, newWorld, rootKeyOf, type FakeWorld } from "./support/fake-views-v3";

const here = dirname(fileURLToPath(import.meta.url));
let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) pass++; else fail++;
  console.log(`${ok ? "DAT " : "LOI "} ${name}${!ok && detail ? "  -> " + detail : ""}`);
};
const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();

function mkWallet(role: "issuer" | "holder" = "issuer"): UnlockedWallet {
  const priv = ed25519.utils.randomPrivateKey();
  const pubHex = "0x" + Buffer.from(ed25519.getPublicKey(priv)).toString("hex");
  const address = addressFromPublicKeyHex(pubHex);
  return { address, publicKeyHex: pubHex, did: `did:vnu:${address}`, role, label: role, keyPair: { privateKey: priv, publicKeyHex: pubHex, address } } as UnlockedWallet;
}
/** Ví đã ĐỔI KHOÁ: địa chỉ/DID của khoá cũ, nhưng ký bằng khoá mới (địa chỉ suy ra từ khoá mới ≠ địa chỉ). */
function rotated(): { wallet: UnlockedWallet; oldKey: string } {
  const w0 = mkWallet(), w1 = mkWallet();
  return { oldKey: w0.publicKeyHex, wallet: { ...w1, address: w0.address, did: w0.did, keyPair: { ...w1.keyPair, address: w0.address } } as UnlockedWallet };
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

interface Scn { payload: any; w: FakeWorld; issuer: UnlockedWallet; holder: UnlockedWallet; vcs: any[]; roots: string[]; vcRoot: string[] }
/** m lô (mỗi lô k văn bằng, dải [r*k, r*k + k)), một đơn vị cấp, một người giữ. */
function scenario(m: number, k = 1, issuer: UnlockedWallet = mkWallet()): Scn {
  const holder = mkWallet("holder");
  const w = newWorld();
  w.issuers.set(issuer.address, newIssuer());
  const vcs: any[] = [], evidence: any[] = [], roots: string[] = [], vcRoot: string[] = [];
  for (let r = 0; r < m; r++) {
    const batchVcs = Array.from({ length: k }, (_, j) => buildVc(issuer, holder.did, r * k + j));
    const { root, proofs } = buildTree(batchVcs.map((v) => leafOf(sha3_256Hex(v))));
    roots.push(root);
    w.batches.set(rootKeyOf(root), newBatch({ issuer: issuer.address, vcType: 1, start: r * k, count: k }));
    batchVcs.forEach((v, j) => {
      vcs.push(v); vcRoot.push(root);
      evidence.push({ vcId: v.id, issuerAddress: issuer.address, issuerPublicKeyHex: issuer.publicKeyHex, vcType: 1, statusIndex: r * k + j, merkleRoot: root, merkleProof: proofs[j]!, proofValue: signMessage(issuer, canonicalize(v)) });
    });
  }
  const vp = { "@context": ["https://www.w3.org/ns/credentials/v1"], type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: vcs, created: iso(NOW) };
  const payload = { v: 2, vp, holderProof: signMessage(holder, canonicalize(vp)), holderPublicKeyHex: holder.publicKeyHex, evidence };
  return { payload, w, issuer, holder, vcs, roots, vcRoot };
}
const run = (s: Scn, views: ChainViews = fakeViews(s.w)): Promise<ClientReport> => verifyPayload(s.payload, views, NOW);
const named = (r: ClientReport, name: string) => r.checks.filter((c) => c.name === name);
const SIG = "Chữ ký của đơn vị cấp", WIN = "Đơn vị cấp không nằm trong cửa sổ bất tín nhiệm khi neo", HELD = "Gốc Merkle không bị tạm ngưng", HOLDER = "Chữ ký người trình bày";
const DRIFT = "Thời điểm dùng khoá của đơn vị cấp được ghi nhận";

try {
  // ===== A. Số lời gọi: ⌈m/16⌉, không phụ thuộc số văn bằng mỗi lô =====
  console.log("A. Số lời gọi");
  check("A0 BUNDLE_CHUNK = 16 (giới hạn hợp đồng v3)", BUNDLE_CHUNK === 16);
  for (const [m, k, want] of [[1, 1, 1], [16, 1, 1], [17, 1, 2], [33, 1, 3], [17, 4, 2], [3, 20, 1]] as const) {
    const s = scenario(m, k); const r = await run(s);
    const c = countCalls(s.w);
    const sent = s.w.calls.flatMap((x) => (x.args[1] as string[]));
    check(`A1 m=${m} lô × k=${k} văn bằng (${m * k} văn bằng) ⇒ ${want} lời gọi get_verify_bundle_multi`, c.getBundleMulti === want && s.w.calls.length === want, JSON.stringify(c));
    check(`A1 m=${m} k=${k}: mỗi lời gọi <= 16 gốc, gốc đã gửi = đúng m gốc khác nhau, không lặp`, s.w.calls.every((x) => (x.args[1] as string[]).length <= 16) && sent.length === m && new Set(sent).size === m && s.roots.every((x) => sent.includes(x)), `${sent.length}`);
    check(`A1 m=${m} k=${k}: hợp lệ cả ${m * k} văn bằng, overallValid=true`, r.overallValid === true && Object.values(r.statusByVcId).every((x) => x.state === "valid") && Object.keys(r.statusByVcId).length === m * k, `${r.overallValid} ${Object.keys(r.statusByVcId).length}`);
    check(`A1 m=${m} k=${k}: KHÔNG gọi getBatchStatus / getStatusList / hasActiveDid / getIdentity trong xác minh`, !c.getBatchStatus && !c.getStatusList && !c.hasActiveDid && !c.getIdentity && !c.getIssuerInfo, JSON.stringify(c));
  }
  {
    // văn bằng thứ 2 của cùng lô không thêm lời gọi: 5 văn bằng / 1 lô = 1 lời gọi, như 1 văn bằng
    const s = scenario(1, 5); await run(s);
    check("A2 5 văn bằng cùng một lô ⇒ 1 lời gọi, 1 gốc", s.w.calls.length === 1 && (s.w.calls[0]!.args[1] as string[]).length === 1);
    const s0 = scenario(1, 1); s0.payload.vp.verifiableCredential = []; s0.payload.evidence = [];
    await run(s0);
    check("A3 bản trình bày không có văn bằng nào vẫn hỏi người giữ 1 lần (gói gọn với 0 gốc), không hơn", s0.w.calls.length === 1 && (s0.w.calls[0]!.args[1] as string[]).length === 0);
  }

  // ===== B. Cụm hỏng / trả sai ⇒ null, không bao giờ đạt =====
  console.log("B. Cụm hỏng");
  {
    const s = scenario(20); s.w.nullCall = { getBundleMulti: (n) => n === 2 };
    const r = await run(s);
    const st = (i: number) => r.statusByVcId[s.vcs[i].id]!.state;
    check("B1 cụm 2 (4 gốc cuối) null ⇒ 16 văn bằng đầu vẫn 'valid', 4 văn bằng cuối 'unknown'", [...Array(16).keys()].every((i) => st(i) === "valid") && [16, 17, 18, 19].every((i) => st(i) === "unknown"), JSON.stringify(Object.values(r.statusByVcId).map((x) => x.state)));
    check("B1 một cụm null ⇒ overallValid=null (không phải true, cũng không phải false)", r.overallValid === null, String(r.overallValid));
    check("B1 không phép nào thành false chỉ vì chuỗi im lặng", !r.checks.some((c) => c.passed === false));
  }
  {
    const s = scenario(20); s.w.nullCall = { getBundleMulti: (n) => n === 1 };
    const r = await run(s);
    check("B2 cụm 1 null, cụm 2 tốt ⇒ khoá hiện hành của người giữ lấy từ cụm tốt: chữ ký người trình bày KHÔNG null", named(r, HOLDER)[0]?.passed === true, JSON.stringify(named(r, HOLDER)[0]));
    check("B2 16 văn bằng cụm 1 'unknown', 4 cụm 2 'valid'; overallValid=null", Object.values(r.statusByVcId).filter((x) => x.state === "unknown").length === 16 && r.overallValid === null);
  }
  {
    const s = scenario(3); s.w.bundleRootsTransform = (rs) => rs.slice(1); // trả 2 phần tử cho 3 gốc
    const r = await run(s);
    check("B3 gói trả thiếu phần tử (roots.length ≠ số gốc hỏi) ⇒ coi cụm hỏng: mọi văn bằng 'unknown', overallValid khác true", Object.values(r.statusByVcId).every((x) => x.state === "unknown") && r.overallValid !== true, JSON.stringify([r.overallValid, Object.values(r.statusByVcId).map((x) => x.state)]));
    const s2 = scenario(3); s2.w.bundleRootsTransform = (rs) => [...rs, rs[0]!];
    const r2 = await run(s2);
    check("B3 gói trả THỪA phần tử ⇒ cũng hỏng, không đoán theo vị trí", Object.values(r2.statusByVcId).every((x) => x.state === "unknown") && r2.overallValid !== true);
  }
  {
    const s = scenario(2); const v = fakeViews(s.w);
    (v as any).getBundleMulti = async () => { throw new Error("mang loi"); };
    let r: ClientReport | null = null; try { r = await run(s, v); } catch { /* */ }
    check("B4 getBundleMulti NÉM lỗi ⇒ verifyPayload không ném; overallValid khác true", r !== null && r.overallValid !== true, JSON.stringify(r?.overallValid));
  }
  {
    // Lát bit sai độ dài: lô đọc được nhưng trạng thái văn bằng không đọc được.
    const s = scenario(1, 3); s.w.batches.get(rootKeyOf(s.roots[0]!))!.badBitsLen = true;
    const r = await run(s);
    const st = named(r, "Văn bằng chưa bị thu hồi");
    check("B5 lát bit sai độ dài ⇒ 'Văn bằng chưa bị thu hồi' null cho cả 3 văn bằng, trạng thái 'unknown', overallValid=null", st.length === 3 && st.every((c) => c.passed === null) && r.overallValid === null && Object.values(r.statusByVcId).every((x) => x.state === "unknown"), JSON.stringify([st.map((c) => c.passed), r.overallValid]));
    check("B5 lát sai độ dài KHÔNG làm 'Chỉ số trạng thái hợp lệ' hỏng (dải vẫn đúng)", named(r, "Chỉ số trạng thái hợp lệ").every((c) => c.passed === true));
  }

  // ===== C. Bit từng văn bằng, lô bị tạm giữ, cả lô bị thu hồi =====
  console.log("C. Trạng thái văn bằng theo bit");
  {
    const s = scenario(1, 4); const b = s.w.batches.get(rootKeyOf(s.roots[0]!))!;
    b.revokedIdx.add(0); b.revokedIdx.add(3); b.suspendedIdx.add(1);
    const r = await run(s);
    const st = s.vcs.map((v) => r.statusByVcId[v.id]!.state);
    check("C1 bit 0,3 thu hồi; 1 tạm ngưng; 2 sạch ⇒ revoked, suspended, valid, revoked", st.join() === "revoked,suspended,valid,revoked", st.join());
    check("C1 overallValid=false (có văn bằng thu hồi)", r.overallValid === false);
  }
  {
    const s = scenario(1, 2); const b = s.w.batches.get(rootKeyOf(s.roots[0]!))!; b.held = true; b.heldAt = 1_700_000_500; b.heldReason = 1;
    const r = await run(s);
    check("C2 lô bị tạm giữ ⇒ mọi văn bằng 'suspended' nhãn 'Lô đang tạm ngưng'; phép 'Gốc Merkle không bị tạm ngưng' false, code root-held",
      Object.values(r.statusByVcId).every((x) => x.state === "suspended" && x.label === "Lô đang tạm ngưng") && named(r, HELD).every((c) => c.passed === false && c.code === "root-held"), JSON.stringify(Object.values(r.statusByVcId)));
    // thu hồi thắng tạm giữ
    b.revokedIdx.add(0);
    const r2 = await run(s);
    check("C2 văn bằng thu hồi trong lô bị giữ ⇒ 'revoked' (thu hồi ưu tiên), văn bằng kia 'suspended'", r2.statusByVcId[s.vcs[0].id]!.state === "revoked" && r2.statusByVcId[s.vcs[1].id]!.state === "suspended");
  }
  {
    const s = scenario(2, 1); const b = s.w.batches.get(rootKeyOf(s.roots[0]!))!; b.revoked = true; b.revokedAt = 1_700_000_900;
    const r = await run(s);
    check("C3 cả lô 1 bị thu hồi ⇒ văn bằng của lô đó 'revoked', lô 2 'valid'", r.statusByVcId[s.vcs[0].id]!.state === "revoked" && r.statusByVcId[s.vcs[1].id]!.state === "valid");
  }
  {
    const s = scenario(1, 1); s.w.batches.get(rootKeyOf(s.roots[0]!))!.exists = false;
    const r = await run(s);
    check("C4 gốc chưa neo trên chuỗi ⇒ không đạt (false) ở phép 'neo', overallValid=false, không có phép cửa sổ/tạm ngưng/trạng thái", r.overallValid === false && named(r, "Gốc Merkle do đơn vị cấp neo trên chuỗi")[0]?.passed === false && !named(r, WIN).length && !named(r, HELD).length && !named(r, "Văn bằng chưa bị thu hồi").length);
  }
  {
    const s = scenario(1, 1); const b = s.w.batches.get(rootKeyOf(s.roots[0]!))!; b.issuer = mkWallet().address; // gốc do địa chỉ khác neo
    const r = await run(s);
    check("C5 gốc do đơn vị khác neo ⇒ 'neo' false ⇒ 'unauthorized'", r.statusByVcId[s.vcs[0].id]!.state === "unauthorized" && r.overallValid === false);
  }

  // ===== D. Cửa sổ bất tín nhiệm khi neo; khoá đơn vị lúc neo =====
  console.log("D. Cửa sổ và khoá lúc neo");
  {
    const s = scenario(1, 1); s.w.batches.get(rootKeyOf(s.roots[0]!))!.validAtAnchor = false;
    const r = await run(s);
    const c = named(r, WIN)[0];
    check("D1 neo trong cửa sổ bất tín nhiệm ⇒ phép CHÍNH false, code issuer-untrusted-window, trạng thái 'unauthorized', nhãn 'Đơn vị cấp không được tin cậy khi cấp'",
      c?.passed === false && c.advisory !== true && c.code === "issuer-untrusted-window" && r.statusByVcId[s.vcs[0].id]!.state === "unauthorized" && r.statusByVcId[s.vcs[0].id]!.label === "Đơn vị cấp không được tin cậy khi cấp" && r.overallValid === false, JSON.stringify([c, r.statusByVcId]));
    const ok = await run(scenario(1, 1));
    check("D1' đối chứng: neo ngoài cửa sổ ⇒ phép true", named(ok, WIN)[0]?.passed === true);
  }
  {
    // Gốc CHƯA neo: không có mốc thời gian nên khoá phải suy ra đúng địa chỉ; ví đã đổi khoá (khoá ký không suy ra địa chỉ) ⇒ phép chữ ký false.
    const R = rotated(); const s = scenario(1, 1, R.wallet); s.w.batches.get(rootKeyOf(s.roots[0]!))!.exists = false;
    const r = await run(s);
    check("D1b gốc chưa neo + khoá ký không suy ra địa chỉ ⇒ phép chữ ký đơn vị false (không có lịch sử để cứu)", named(r, SIG)[0]?.passed === false, JSON.stringify(named(r, SIG)[0]));
    const s2 = scenario(1, 1); s2.w.batches.get(rootKeyOf(s2.roots[0]!))!.exists = false;
    check("D1b đối chứng: gốc chưa neo + khoá đúng địa chỉ ⇒ phép chữ ký true (chỉ phép 'neo' hỏng)", named(await run(s2), SIG)[0]?.passed === true);
  }
  // khoá lúc neo: (có lịch sử?, trạng thái 0/1/2, khoá khớp?, ví đã đổi khoá?)
  const keyCase = (label: string, o: { rot: boolean; history: boolean; status: 0 | 1 | 2; keyMatches: boolean }, want: { sig: boolean; drift?: boolean; overall: boolean }) => async () => {
    const R = o.rot ? rotated() : null;
    const issuer = R ? R.wallet : mkWallet();
    const s = scenario(1, 1, issuer);
    const b = s.w.batches.get(rootKeyOf(s.roots[0]!))!;
    b.keyHasHistory = o.history; b.keyStatus = o.status; b.key = o.keyMatches ? issuer.publicKeyHex : (R ? R.oldKey : mkWallet().publicKeyHex);
    const r = await run(s);
    const sig = named(r, SIG)[0], drift = named(r, DRIFT)[0];
    check(`D2 ${label}: phép chữ ký đơn vị passed=${want.sig}; cảnh báo 'thời điểm dùng khoá' ${want.drift ? "CÓ (advisory, false)" : "không có"}; overallValid=${want.overall}`,
      sig?.passed === want.sig && (want.drift ? drift?.advisory === true && drift.passed === false : drift === undefined) && r.overallValid === want.overall, JSON.stringify([sig?.passed, sig?.detail, drift?.passed, r.overallValid]));
    return r;
  };
  await keyCase("chưa có lịch sử, khoá suy ra đúng địa chỉ, trạng thái 1", { rot: false, history: false, status: 1, keyMatches: true }, { sig: true, overall: true })();
  await keyCase("chưa có lịch sử, khoá đúng địa chỉ, trạng thái 2 (không chắc)", { rot: false, history: false, status: 2, keyMatches: true }, { sig: true, drift: true, overall: true })();
  await keyCase("chưa có lịch sử nhưng khoá KHÔNG suy ra địa chỉ (ví đã đổi khoá ngoài chuỗi lịch sử)", { rot: true, history: false, status: 1, keyMatches: true }, { sig: false, overall: false })();
  await keyCase("có lịch sử, khoá khớp khoá lúc neo, trạng thái 1 (chắc chắn)", { rot: true, history: true, status: 1, keyMatches: true }, { sig: true, overall: true })();
  await keyCase("có lịch sử, khoá khớp, trạng thái 2 (đổi khoá ngoài hệ thống) ⇒ đạt kèm cảnh báo", { rot: true, history: true, status: 2, keyMatches: true }, { sig: true, drift: true, overall: true })();
  await keyCase("có lịch sử, trạng thái 0 (không biết) ⇒ không đạt", { rot: true, history: true, status: 0, keyMatches: true }, { sig: false, overall: false })();
  {
    // D2g: không lịch sử + status 2 + khoá ký không suy ra địa chỉ (đổi auth key ngoài key_history): so với auth key HIỆN HÀNH (getIdentity).
    // Đếm getIdentity: chỉ ở nhánh này (status 2, không lịch sử, khoá không suy ra địa chỉ); status 1 không bao giờ gọi.
    const idCase = async (label: string, status: 1 | 2, auth: (kd: string) => string | null | "throw", want: { sig: boolean | null; drift: boolean; overall: boolean | null; calls: number }) => {
      const R = rotated(); const s = scenario(1, 1, R.wallet);
      const kd = addressFromPublicKeyHex(R.wallet.publicKeyHex); // địa chỉ suy từ khoá ký ≠ địa chỉ đơn vị
      const b = s.w.batches.get(rootKeyOf(s.roots[0]!))!; b.keyHasHistory = false; b.keyStatus = status; b.key = "0x";
      s.w.extra = { getIdentity: async () => { const a = auth(kd); if (a === "throw") throw new Error("429"); return a === null ? null : { didActive: true, issuerActive: true, authKey: a }; } };
      const r = await run(s);
      const sig = named(r, SIG)[0], drift = named(r, DRIFT)[0];
      const n = countCalls(s.w).getIdentity ?? 0;
      check(`D2g ${label}: phép chữ ký passed=${want.sig}; cảnh báo 'thời điểm dùng khoá' ${want.drift ? "CÓ (advisory)" : "không có"}; overall=${want.overall}; số lời gọi getIdentity=${want.calls}`,
        sig?.passed === want.sig && (want.drift ? drift?.advisory === true && drift.code === "issuer-key-uncertain" && drift.passed === false : drift === undefined) && r.overallValid === want.overall && n === want.calls,
        JSON.stringify([sig?.passed, sig?.detail, drift?.passed, r.overallValid, n]));
    };
    await idCase("status 2, không lịch sử, authKey hiện hành = địa chỉ suy từ khoá ký ⇒ ĐẠT kèm cảnh báo issuer-key-uncertain", 2, (kd) => kd, { sig: true, drift: true, overall: true, calls: 1 });
    await idCase("status 2, authKey hiện hành KHÁC khoá ký ⇒ không đạt (không cảnh báo)", 2, () => "0x" + "ab".repeat(32), { sig: false, drift: false, overall: false, calls: 1 });
    await idCase("status 2, getIdentity trả null ⇒ chưa kiểm được (null), không bao giờ đạt", 2, () => null, { sig: null, drift: false, overall: null, calls: 1 });
    await idCase("status 2, getIdentity ném lỗi ⇒ chưa kiểm được (null)", 2, () => "throw", { sig: null, drift: false, overall: null, calls: 1 });
    await idCase("status 1 (chắc chắn) + khoá không suy ra địa chỉ ⇒ không đạt và KHÔNG gọi getIdentity (dù authKey khớp)", 1, (kd) => kd, { sig: false, drift: false, overall: false, calls: 0 });
    // Nhánh khác không được gọi getIdentity: khoá đúng địa chỉ (status 2) và có lịch sử.
    const s2 = scenario(1, 1); const b2 = s2.w.batches.get(rootKeyOf(s2.roots[0]!))!; b2.keyHasHistory = false; b2.keyStatus = 2;
    s2.w.extra = { getIdentity: async () => ({ didActive: true, issuerActive: true, authKey: "0x1" }) };
    await run(s2);
    check("D2g khoá suy ra đúng địa chỉ (status 2, không lịch sử) ⇒ KHÔNG gọi getIdentity", (countCalls(s2.w).getIdentity ?? 0) === 0, JSON.stringify(countCalls(s2.w)));
  }
  {
    await keyCase("ví đã đổi khoá, có lịch sử, khoá ký ≠ khoá lúc neo", { rot: true, history: true, status: 1, keyMatches: false }, { sig: false, overall: false })();
    // Khoá CŨ (suy ra đúng địa chỉ) ký sau khi đã đổi khoá: lịch sử nói khoá lúc neo là khoá khác.
    const r = await keyCase("khoá cũ (suy ra địa chỉ) ký, lịch sử nói khoá lúc neo là khoá khác", { rot: false, history: true, status: 1, keyMatches: false }, { sig: false, overall: false })();
    check("D3 lý do nêu 'tại thời điểm neo ... đã đổi khoá'", /tại thời điểm neo/.test(named(r, SIG)[0]?.detail ?? "") && /đã đổi khoá/.test(named(r, SIG)[0]?.detail ?? ""), named(r, SIG)[0]?.detail);
  }
  {
    // Khoá hiện hành của người trình bày: auth key ≠ địa chỉ (đã đổi khoá) và khoá ký ≠ khoá hiện hành ⇒ không đạt, bảo "tạo lại"
    const s = scenario(1, 1); s.w.holderAuth = () => "0x" + "ee".repeat(32);
    const r = await run(s);
    check("D4 người giữ đã đổi khoá (khoá xác thực hiện hành khác khoá ký) ⇒ chữ ký người trình bày false, nêu 'tạo lại bản trình bày'", named(r, HOLDER)[0]?.passed === false && /tạo lại/.test(named(r, HOLDER)[0]?.detail ?? "") && r.overallValid === false, JSON.stringify(named(r, HOLDER)[0]));
    const s2 = scenario(1, 1); s2.w.holderActive = () => false;
    const r2 = await run(s2);
    check("D5 DID người giữ không hoạt động ⇒ phép validity false, trạng thái 'invalid'", named(r2, "DID người trình bày còn hoạt động")[0]?.passed === false && r2.statusByVcId[s2.vcs[0].id]!.state === "invalid");
  }

  // ===== E. Cầu dao là MODULE: dùng chung mọi instance chainViews(); treo cứng tự mở sau 15 s =====
  console.log("E. Cầu dao");
  {
    const base = "http://127.0.0.1:4097/v1";
    const realFetch = globalThis.fetch, realNow = performance.now.bind(performance);
    let fetchCalls = 0; let mode: "slow-fail" | "ok" = "slow-fail";
    const s = scenario(1, 1);
    const holderAddr = s.holder.address;
    globalThis.fetch = (async (input: any, init?: any) => {
      const url = String(input?.url ?? input);
      if (!url.startsWith(base)) return realFetch(input, init);
      fetchCalls++;
      if (mode === "slow-fail") { await new Promise((ok) => setTimeout(ok, 2300)); throw new TypeError("Failed to fetch"); }
      const { chainReply } = await import("./support/fake-views-v3");
      const b = JSON.parse(String(init?.body));
      return new Response(JSON.stringify(await chainReply(s.w, b.function, b.arguments)), { status: 200 });
    }) as typeof fetch;
    const src = buildSync({
      entryPoints: [resolve(here, "../src/lib/verify.ts")], bundle: true, format: "esm", platform: "node", write: false,
      define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: base, VITE_CHAIN_FAUCET: base, VITE_CONTRACT_ADDRESS: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01" }) },
    }).outputFiles[0].text;
    const V = (await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"))) as typeof import("../src/lib/verify");
    try {
      V.resetChainBreaker();
      const a = V.chainViews();
      const first = await a.getBundleMulti(holderAddr, []);
      check("E1 nút treo (lỗi sau 2,3 s) ⇒ null và cầu dao cứng bật", first === null && fetchCalls === 1, `fetch=${fetchCalls}`);
      const b2 = V.chainViews(); // instance KHÁC: cầu dao là của module, dùng chung
      const before = fetchCalls;
      const second = await b2.getBundleMulti(holderAddr, []);
      check("E2 instance chainViews() khác vẫn bị chặn ngay: null, KHÔNG gửi thêm lời gọi (cầu dao dùng chung)", second === null && fetchCalls === before, `fetch ${before}->${fetchCalls}`);
      mode = "ok";
      const stillDown = await V.chainViews().getBatchStatus([s.roots[0]!]);
      check("E3 nút đã bình thường nhưng còn trong 15 s ⇒ vẫn null, không gọi (không xếp hàng vô ích)", stillDown === null && fetchCalls === before);
      // Đồng hồ đơn điệu giả: +16 s (không đợi thật)
      performance.now = () => realNow() + 16_000;
      const after = await V.chainViews().getBatchStatus([s.roots[0]!]);
      check("E4 sau 15 s (đồng hồ giả +16 s) cầu dao tự mở: lời gọi được gửi và có kết quả", after !== null && after[0]!.exists === true && fetchCalls === before + 1, `fetch ${before}->${fetchCalls} ${JSON.stringify(after)?.slice(0, 60)}`);
      performance.now = realNow;
      // resetChainBreaker mở ngay
      mode = "slow-fail"; V.resetChainBreaker();
      void V.chainViews().getBatchStatus([s.roots[0]!]); // làm cầu dao bật lại sau 2,3 s
      await new Promise((ok) => setTimeout(ok, 2600));
      const tripped = fetchCalls;
      mode = "ok";
      check("E5 cầu dao đã bật lại", (await V.chainViews().getBatchStatus([s.roots[0]!])) === null && fetchCalls === tripped);
      V.resetChainBreaker();
      check("E5 resetChainBreaker() mở ngay lập tức (người dùng bấm 'Kiểm lại')", (await V.chainViews().getBatchStatus([s.roots[0]!])) !== null && fetchCalls === tripped + 1);
    } finally { performance.now = realNow; globalThis.fetch = realFetch; V.resetChainBreaker(); }
  }

  // ===== F. Két: trạng thái hiệu lực = ⌈m/64⌉ lời gọi get_batch_status =====
  console.log("F. Két (Holder.statusesOfRecords)");
  {
    const src = resolve(here, "../src/pages/Holder.tsx");
    const { readFileSync } = await import("node:fs");
    const out = buildSync({
      stdin: { contents: readFileSync(src, "utf8"), resolveDir: dirname(src), sourcefile: src, loader: "tsx" },
      bundle: true, format: "esm", platform: "node", write: false, jsx: "automatic",
      // Holder.tsx kéo theo thư viện CommonJS (require "fs"): cấp require cho bản bundle ESM chạy từ URL dữ liệu.
      banner: { js: `import { createRequire as __cr } from "node:module"; const require = __cr(${JSON.stringify(here + "/")});` },
      define: { "import.meta.env": JSON.stringify({ VITE_CHAIN_FULLNODE: "http://127.0.0.1:4097/v1", VITE_CONTRACT_ADDRESS: "0x4d18a7c4f21d63d8815c01b9a9173d46eae8c9a44ff96f0cfd65d4eec82cfc01" }) },
    }).outputFiles[0]!.text;
    const H = (await import("data:text/javascript;base64," + Buffer.from(out).toString("base64"))) as { statusesOfRecords: any; statusOfMeta: any };
    const mkMeta = (root: string | undefined, idx: number | null | undefined, expiresAt?: string) => ({ merkleRoot: root, statusIndex: idx, ...(expiresAt ? { expiresAt } : {}) });
    const rec = (i: number, meta: any) => ({ vcId: "vc" + i, meta });
    const w = newWorld(); const ISS = mkWallet().address;
    const R = (i: number) => "0x" + i.toString(16).padStart(64, "0");
    w.batches.set(rootKeyOf(R(1)), newBatch({ issuer: ISS, start: 10, count: 4, revokedIdx: new Set([10]), suspendedIdx: new Set([11]) }));
    w.batches.set(rootKeyOf(R(2)), newBatch({ issuer: ISS, start: 20, count: 2, held: true }));
    w.batches.set(rootKeyOf(R(3)), newBatch({ issuer: ISS, start: 30, count: 2, revoked: true }));
    w.batches.set(rootKeyOf(R(4)), newBatch({ issuer: ISS, start: 40, count: 2, badBitsLen: true }));
    const recs = [
      rec(1, mkMeta(R(1), 10)), rec(2, mkMeta(R(1), 11)), rec(3, mkMeta(R(1), 12)), rec(4, mkMeta(R(1), 14)), // 14 ngoài dải (10..13)
      rec(5, mkMeta(R(2), 20)), rec(6, mkMeta(R(3), 31)), rec(7, mkMeta(R(4), 40)), rec(8, mkMeta(R(5), 50)),   // R5 chưa neo
      rec(9, mkMeta(undefined, 1)), rec(10, mkMeta(R(1), null)), rec(11, mkMeta(R(1), 13, "2001-01-01T00:00:00Z")),
    ];
    const got = await H.statusesOfRecords(recs, fakeViews(w)) as Map<string, string>;
    const exp: Record<string, string> = { vc1: "revoked", vc2: "suspended", vc3: "active", vc4: "unknown", vc5: "suspended", vc6: "revoked", vc7: "unknown", vc8: "unknown", vc9: "unknown", vc10: "unknown", vc11: "expired" };
    check("F1 trạng thái từng văn bằng: bit thu hồi/tạm ngưng, lô giữ ⇒ suspended, lô thu hồi ⇒ revoked, ngoài dải ⇒ unknown, lát sai ⇒ unknown, thiếu gốc/chỉ số ⇒ unknown, hết hạn ⇒ expired",
      Object.entries(exp).every(([k, v]) => got.get(k) === v), JSON.stringify([...got]));
    // 145.78 mục 13 (đặc tả mới): lô không tồn tại ⇒ "unknown" (chưa kiểm được), không khẳng định "revoked"; ca cũ khoá hành vi v2.
    check("F2 gốc chưa neo ⇒ 'unknown' (không khẳng định thu hồi)", got.get("vc8") === "unknown", String(got.get("vc8")));
    check("F3 11 văn bằng / 5 gốc ⇒ ĐÚNG 1 lời gọi get_batch_status", w.calls.length === 1 && w.calls[0]!.fn === "getBatchStatus" && (w.calls[0]!.args[0] as string[]).length === 5, JSON.stringify(w.calls.map((c) => [c.fn, (c.args[0] as string[]).length])));
    // m lô lớn
    const w2 = newWorld();
    for (let i = 1; i <= 130; i++) w2.batches.set(rootKeyOf(R(i)), newBatch({ issuer: ISS, start: i * 10, count: 1 }));
    const recs2 = Array.from({ length: 130 }, (_, i) => rec(i, mkMeta(R(i + 1), (i + 1) * 10)));
    const got2 = await H.statusesOfRecords(recs2, fakeViews(w2)) as Map<string, string>;
    check("F4 130 gốc ⇒ 3 lời gọi (⌈130/64⌉), mỗi lời gọi <= 64 gốc; cả 130 'active'", w2.calls.length === 3 && w2.calls.every((c) => (c.args[0] as string[]).length <= 64) && [...got2.values()].every((x) => x === "active") && got2.size === 130, `${w2.calls.length}`);
    const w3 = newWorld(); w3.nullCall = { getBatchStatus: () => true };
    const got3 = await H.statusesOfRecords(recs, fakeViews(w3)) as Map<string, string>;
    check("F5 chuỗi không trả lời ⇒ MỌI văn bằng 'unknown', không văn bằng nào 'active'", [...got3.values()].every((x) => x === "unknown") && got3.size === 11, JSON.stringify([...got3]));
    const w4 = newWorld(); for (const [k, v] of w.batches) w4.batches.set(k, v); w4.batchTransform = (b) => b.slice(1);
    const got4 = await H.statusesOfRecords(recs, fakeViews(w4)) as Map<string, string>;
    check("F6 chuỗi trả thiếu phần tử ⇒ mọi văn bằng 'unknown' (không đoán theo vị trí)", [...got4.values()].every((x) => x === "unknown"));
    // 5 văn bằng cùng lô không thêm lời gọi
    const w5 = newWorld(); w5.batches.set(rootKeyOf(R(1)), newBatch({ issuer: ISS, start: 0, count: 5 }));
    await H.statusesOfRecords(Array.from({ length: 5 }, (_, i) => rec(i, mkMeta(R(1), i))), fakeViews(w5));
    check("F7 5 văn bằng cùng một lô ⇒ 1 lời gọi, 1 gốc", w5.calls.length === 1 && (w5.calls[0]!.args[0] as string[]).length === 1);
  }
} catch (e) { console.log("LOI  ngoai le:", (e as Error)?.stack ?? e); fail++; }

// ===== G. Nút "Kiểm lại trạng thái" ở két (pages/Holder.tsx): đặt lại cầu dao TRƯỚC khi hỏi lại (145.55 mục 8) =====
// Cầu dao dùng chung cả module: nếu nút treo từng bật cầu dao cứng (15 s), bấm "Kiểm lại" mà không đặt lại thì refetch vẫn trả null ngay (không gọi nút).
// Hành vi của resetChainBreaker kiểm ở pending-scale-check (A3); ở đây kiểm Holder thật sự GỌI nó, đúng thứ tự, ở đúng nút (đọc mã nguồn: không dựng được React ở tsx).
try {
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(resolve(here, "../src/pages/Holder.tsx"), "utf8");
  const btn = /<button[^>]*onClick=\{\(\) => \{([^}]*)\}\}[^>]*>\s*Kiểm lại trạng thái\s*<\/button>/.exec(src)?.[1] ?? "";
  const iReset = btn.indexOf("resetChainBreaker()"), iRefetch = btn.indexOf("statuses.refetch()");
  check("G1 nút 'Kiểm lại trạng thái' gọi resetChainBreaker() RỒI mới statuses.refetch() (đúng thứ tự)", iReset >= 0 && iRefetch > iReset, btn.trim());
  check("G2 Holder nhập resetChainBreaker từ ../lib/verify (không phải bản tự viết)", /import \{[^}]*\bresetChainBreaker\b[^}]*\} from "..\/lib\/verify"/.test(src));
} catch (e) { console.log("LOI  ngoai le G:", (e as Error)?.stack ?? e); fail++; }
console.log(`\n${pass}/${pass + fail} ${fail === 0 ? "DAT" : "LOI"}`);
process.exit(fail === 0 ? 0 : 1);
