// Bằng chứng "GPA ≥ t" (src/lib/gpaProof.ts) và các phép đọc GPA của catalog.ts. Kỳ vọng viết theo đặc tả C2 bước 1 / B1
// (docs/PHAN-TICH-TINH-NANG-NANG-CAO.md). Nguồn độc lập: tests/fixtures/gen-gpa-proof-vectors.py (ristretto255 tự cài, đối chiếu
// RFC 9496/9380) lập vector cho TS kiểm và kiểm lại bằng chứng TS lập. Kẻ gian ở đây dùng mã lập bằng chứng RIÊNG.
//   cd frontend && ../tests/node_modules/.bin/tsx tests/gpa-range-check.ts
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ristretto255, ristretto255_hasher } from "@noble/curves/ed25519";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils";
import { commitGpa, GPA_PROOF_VERSION, openingOf, proveGpaAtLeast, verifyGpaAtLeast, type GpaContext, type GpaProof } from "../src/lib/gpaProof";
import { formatGpa, GPA_MARKS, gpaClaimName, gpaThresholds, gpaTo100 } from "../src/lib/catalog";

let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail: unknown = "") => {
  if (ok) pass++; else fail++;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail !== "" ? `  -> ${JSON.stringify(detail)}` : ""}`);
};
const why = (f: () => unknown): string => { try { f(); return ""; } catch (e) { return (e as Error).message; } };
const fx = (n: string) => fileURLToPath(new URL(`./fixtures/${n}`, import.meta.url));

const ctx: GpaContext = { contentHash: "0x" + "ab".repeat(32), vcId: "urn:uuid:vc-1", aud: "did:vnu:0x" + "11".repeat(32), nonce: "nonce-1" };
const { commit, r } = commitGpa(342);
const prove = (g: number, t: number, rr = r, c = ctx) => proveGpaAtLeast({ g, r: rr, t, ctx: c });
const verify = (proof: unknown, o: { commit?: unknown; t?: number; ctx?: GpaContext } = {}) =>
  verifyGpaAtLeast(proof, { commit: "commit" in o ? o.commit : commit, t: o.t ?? 320, ctx: o.ctx ?? ctx });
const good = prove(342, 320);

console.log("== Biên và ngưỡng bất kỳ");
for (const [g, t] of [[320, 320], [0, 0], [400, 400], [400, 0], [342, 0], [307, 307], [400, 307], [342, 342], [341, 307]] as const) {
  const c = commitGpa(g);
  let ok: unknown;
  try { ok = verifyGpaAtLeast(prove(g, t, c.r), { commit: c.commit, t, ctx }); } catch (e) { ok = (e as Error).message; }
  check(`g=${g}, t=${t}: lập và kiểm đạt`, ok === true, ok);
}
for (const [g, t] of [[319, 320], [0, 1], [399, 400], [306, 307], [0, 400]] as const) {
  check(`g=${g}, t=${t} (thấp hơn mốc): không lập được`, why(() => prove(g, t, commitGpa(g).r)) === "GPA thấp hơn mốc cần chứng minh", why(() => prove(g, t, commitGpa(g).r)));
}
for (const [g, t] of [[342, 401], [342, -1], [342, 320.5], [401, 320], [-1, 0], [3.42, 0], [NaN, 0], [342, NaN]] as const) {
  check(`g=${g}, t=${t}: ngoài thang, không lập được`, why(() => proveGpaAtLeast({ g, r, t, ctx })) === "GPA hoặc mốc ngoài thang 0 đến 4", why(() => proveGpaAtLeast({ g, r, t, ctx })));
}
check("commitGpa từ chối ngoài thang", [401, -1, 3.5, NaN].every((g) => why(() => commitGpa(g)) === "GPA ngoài thang 0 đến 4"));
check("cam kết và r mới mỗi lần cấp", (() => { const a = commitGpa(342), b = commitGpa(342); return a.commit !== b.commit && a.r !== b.r; })());

console.log("== Hai lần lập khác nhau");
{
  const again = prove(342, 320);
  check("cùng đầu vào: mọi c, a0, a1, z0, z1 đều khác, cả hai đạt",
    verify(good) && verify(again) && good.bits.every((b, i) => (["c", "a0", "a1", "z0", "z1"] as const).every((k) => b[k] !== again.bits[i]![k])));
  const text = JSON.stringify(good);
  check("bằng chứng không chứa r, không chứa khoá g", !text.includes(r) && !/"g"|"r"|opening/.test(text) && Object.keys(good).sort().join() === "bits,t,v");
}

console.log("== Đổi từng thành phần");
const Point = ristretto255.Point, L = Point.Fn.ORDER, G = Point.BASE;
const otherPoint = bytesToHex(G.multiply(12345n).toBytes());
const sx = (s: bigint) => s.toString(16).padStart(64, "0");
const mod = (x: bigint) => ((x % L) + L) % L;
const edit = (f: (p: any) => void, src: GpaProof = good): any => { const p = structuredClone(src) as any; f(p); return p; };
for (const k of ["c", "a0", "a1", "e0", "z0", "z1"] as const) {
  const survive = good.bits.flatMap((b, i) => (verify(edit((p) => { p.bits[i][k] = k === "c" || k === "a0" || k === "a1" ? otherPoint : sx(mod(BigInt(`0x${b[k]}`) + 1n)); })) ? [i] : []));
  check(`đổi ${k} của từng bit (9/9) ⇒ hỏng`, survive.length === 0, survive);
}
check("đổi C (cam kết khác của CÙNG điểm)", !verify(good, { commit: commitGpa(342).commit }));
check("đổi C thành điểm bất kỳ / đơn vị", !verify(good, { commit: otherPoint }) && !verify(good, { commit: "00".repeat(32) }));
check("đổi t của bên hỏi", !verify(good, { t: 321 }) && !verify(good, { t: 319 }));
check("đổi cả t trong bằng chứng lẫn của bên hỏi", !verify(edit((p) => { p.t = 319; }), { t: 319 }) && !verify(edit((p) => { p.t = 321; }), { t: 321 }));
for (const k of ["contentHash", "vcId", "aud", "nonce"] as const) {
  check(`đổi ngữ cảnh ${k} ⇒ hỏng`, !verify(good, { ctx: { ...ctx, [k]: ctx[k] + "x" } }));
}
check("dịch ranh giới giữa aud và nonce ⇒ hỏng (mỗi phần có độ dài riêng)", !verify(good, { ctx: { ...ctx, aud: ctx.aud + ctx.nonce[0], nonce: ctx.nonce.slice(1) } }));
check("hoán đổi hai bit ⇒ hỏng", !verify(edit((p) => { [p.bits[1], p.bits[4]] = [p.bits[4], p.bits[1]]; })));
check("đảo thứ tự 9 bit ⇒ hỏng", !verify(edit((p) => { p.bits.reverse(); })));
check("đổi e0 với z0 ⇒ hỏng", !verify(edit((p) => { const b = p.bits[0]; [b.e0, b.z0] = [b.z0, b.e0]; })));

console.log("== Đầu vào hỏng: false, không ném");
const quiet = (name: string, f: () => boolean) => {
  let got: boolean | string;
  try { got = f(); } catch (e) { got = `ném: ${(e as Error).message}`; }
  check(name, got === false, got);
};
// Cộng L: phương trình nhóm vẫn đúng, chỉ phép kiểm "nhỏ hơn bậc nhóm" mới chặn được.
for (const k of ["e0", "z0", "z1"] as const) {
  quiet(`vô hướng ${k} + L (không chuẩn tắc)`, () => verify(edit((p) => { p.bits[3][k] = sx(BigInt(`0x${p.bits[3][k]}`) + L); })));
}
quiet("vô hướng = L", () => verify(edit((p) => { p.bits[0].z0 = sx(L); })));
quiet("vô hướng viết hoa", () => verify(edit((p) => { p.bits[0].z0 = p.bits[0].z0.toUpperCase(); })));
quiet("vô hướng thiếu chữ số", () => verify(edit((p) => { p.bits[0].z0 = p.bits[0].z0.slice(2); })));
quiet("vô hướng có 0x", () => verify(edit((p) => { p.bits[0].z0 = "0x" + p.bits[0].z0; })));
quiet("vô hướng là số", () => verify(edit((p) => { p.bits[0].e0 = 5; })));
const badPoints = JSON.parse(readFileSync(fx("rfc-ristretto255-vectors.json"), "utf8")).invalid as string[];
check(`RFC 9496 A.2: ${badPoints.length} mã điểm không hợp lệ đều bị từ chối ở c, a0, a1 và ở cam kết`,
  badPoints.length === 29 && badPoints.every((h) => !verify(edit((p) => { p.bits[0].c = h; })) && !verify(edit((p) => { p.bits[0].a0 = h; }))
    && !verify(edit((p) => { p.bits[0].a1 = h; })) && !verify(good, { commit: h })));
quiet("điểm sai dạng (ngắn)", () => verify(edit((p) => { p.bits[0].c = "00"; })));
quiet("cam kết sai dạng", () => verify(good, { commit: "zz" }));
for (const [n, c] of [["undefined", undefined], ["null", null], ["số", 5], ["đối tượng", {}]] as const) quiet(`cam kết ${n}`, () => verify(good, { commit: c }));
quiet("trường lạ ở gốc", () => verify(edit((p) => { p.extra = 1; })));
quiet("trường lạ ở bit", () => verify(edit((p) => { p.bits[2].extra = 1; })));
quiet("thiếu trường v", () => verify(edit((p) => { delete p.v; })));
quiet("thiếu trường z1 ở bit", () => verify(edit((p) => { delete p.bits[8].z1; })));
quiet("thay trường z1 bằng trường lạ (đủ số khoá)", () => verify(edit((p) => { p.bits[8].zz = p.bits[8].z1; delete p.bits[8].z1; })));
quiet("8 bit", () => verify(edit((p) => { p.bits.pop(); })));
quiet("10 bit", () => verify(edit((p) => { p.bits.push(structuredClone(p.bits[8])); })));
quiet("0 bit", () => verify(edit((p) => { p.bits = []; })));
quiet("phiên bản khác", () => verify(edit((p) => { p.v = "vnu-trust/gpa-proof/v2"; })));
quiet("t là chuỗi", () => verify(edit((p) => { p.t = "320"; })));
quiet("bits là đối tượng", () => verify(edit((p) => { p.bits = { ...p.bits, length: 9 }; })));
quiet("một bit là null", () => verify(edit((p) => { p.bits[5] = null; })));
quiet("một bit là mảng", () => verify(edit((p) => { p.bits[5] = Object.values(p.bits[5]); })));
for (const [n, v] of [["null", null], ["undefined", undefined], ["mảng", []], ["số", 7], ["chuỗi", JSON.stringify(good)], ["đối tượng rỗng", {}]] as const) quiet(`bằng chứng là ${n}`, () => verify(v));
quiet("mốc ngoài thang ở bên hỏi", () => verify(edit((p) => { p.t = 401; }), { t: 401 }));
quiet("ngữ cảnh thiếu trường", () => verify(good, { ctx: { ...ctx, nonce: undefined as unknown as string } }));

console.log("== Kẻ gian tự lập bằng chứng (mã riêng trong test)");
const H = ristretto255_hasher.hashToCurve(utf8ToBytes("vnu-trust/gpa-commit/v1/H"), { DST: "vnu-trust/gpa-commit/v1/H-ristretto255" }) as unknown as typeof G;
const mul = (P: typeof G, s: bigint) => (mod(s) === 0n ? Point.ZERO : P.multiply(mod(s)));
const phex = (P: typeof G) => bytesToHex(P.toBytes());
let seed = 7n;
const rnd = () => (seed = mod(seed * 0x1000000000000000000000000000000f7n + 0x9e3779b97f4a7c15f39cc0605cedc835n));
function challengeOf(C: typeof G, t: number, pts: typeof G[], c: GpaContext): bigint {
  const parts = [utf8ToBytes(GPA_PROOF_VERSION), G.toBytes(), H.toBytes(), C.toBytes(), utf8ToBytes(String(t)), ...pts.map((P) => P.toBytes()),
    ...[c.contentHash, c.vcId, c.aud, c.nonce].map(utf8ToBytes)];
  return ristretto255_hasher.hashToScalar(concatBytes(...parts.flatMap((p) => [new Uint8Array([0, 0, p.length >> 8, p.length & 255]), p])),
    { DST: "vnu-trust/gpa-proof/v1/challenge" });
}
/** `values[i]` là số giấu trong C_i. Nhánh thật chỉ khi giá trị là 0 hoặc 1; ngược lại đành giả cả hai nhánh. r_0 bù để Σ 2^i r_i = r. */
function forge(g: bigint, secret: bigint, t: number, values: bigint[], c: GpaContext = ctx): GpaProof {
  const C = mul(G, g).add(mul(H, secret));
  const rest = values.slice(1).map(() => rnd());
  const rs = [mod(secret - rest.reduce((s, x, i) => s + x * (1n << BigInt(i + 1)), 0n)), ...rest];
  const w = values.map((v, i) => {
    const ci = mul(G, v).add(mul(H, rs[i]!)), P = [ci, ci.subtract(G)];
    const real = v === 0n ? 0 : v === 1n ? 1 : -1;
    const k = rnd(), e = [rnd(), rnd()], z = [rnd(), rnd()];
    const A = [0, 1].map((j) => (j === real ? mul(H, k) : mul(H, z[j]!).subtract(mul(P[j]!, e[j]!))));
    return { ci, A, real, k, e, z, r: rs[i]! };
  });
  const e = challengeOf(C, t, [...w.map((x) => x.ci), ...w.map((x) => x.A[0]!), ...w.map((x) => x.A[1]!)], c);
  return {
    v: GPA_PROOF_VERSION, t,
    bits: w.map((x) => {
      let [e0, z0, z1] = [x.e[0]!, x.z[0]!, x.z[1]!];
      if (x.real === 0) { e0 = mod(e - x.e[1]!); z0 = mod(x.k + e0 * x.r); }
      if (x.real === 1) z1 = mod(x.k + mod(e - e0) * x.r);
      return { c: phex(x.ci), a0: phex(x.A[0]!), a1: phex(x.A[1]!), e0: sx(e0), z0: sx(z0), z1: sx(z1) };
    }),
  };
}
const bitsOfN = (d: number) => Array.from({ length: 9 }, (_, i) => BigInt((d >> i) & 1));
const rBig = BigInt(`0x${r}`);
const sumOk = (p: GpaProof, C: string, t: number) => p.bits.reduce((s, b, i) => s.add(mul(Point.fromBytes(Buffer.from(b.c, "hex")), 1n << BigInt(i))), Point.ZERO)
  .equals(Point.fromBytes(Buffer.from(C, "hex")).subtract(mul(G, BigInt(t))));
check("đối chứng: mã của kẻ gian lập trung thực thì được nhận (nên các ca từ chối dưới đây là đúng lý do)", verify(forge(342n, rBig, 320, bitsOfN(22))));
{
  // g = 342 < t = 350: hiệu -8 mod L, không tách được thành bit 0/1.
  const neg = forge(342n, rBig, 350, [mod(-8n), 0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n]);
  check("g < t, nhét số âm (mod L) vào bit thấp: tổng khớp nhưng bị phép kiểm OR chặn", sumOk(neg, commit, 350) && !verify(neg, { t: 350 }));
  const two = forge(342n, rBig, 340, [2n, 0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n]);
  check("bit giá trị 2: tổng khớp (d = 2) nhưng bị phép kiểm OR chặn", sumOk(two, commit, 340) && !verify(two, { t: 340 }));
  const hi = forge(342n, rBig, 350, [...bitsOfN(504).slice(0, 8), mod((mod(-8n) - 248n) * modInv(256n))]);
  check("g < t, dồn phần âm vào bit cao nhất: bị chặn", sumOk(hi, commit, 350) && !verify(hi, { t: 350 }));
  const wrongSum = forge(342n, rBig, 350, bitsOfN(0));
  check("g < t, 9 bit hợp lệ của d = 0: từng bit đúng nhưng tổng không khớp C − t·G", !sumOk(wrongSum, commit, 350) && !verify(wrongSum, { t: 350 }));
  const lie = forge(342n, rBig, 320, bitsOfN(80));
  check("g ≥ t nhưng 9 bit của hiệu khác: tổng không khớp", !sumOk(lie, commit, 320) && !verify(lie, { t: 320 }));
  check("tự khai g cao hơn (C khác cam kết đơn vị cấp ký)", !verify(forge(400n, rBig, 350, bitsOfN(50)), { t: 350 }));
  const other = commitGpa(400);
  const copied = prove(400, 350, other.r);
  check("chép bằng chứng của văn bằng khác (GPA cao hơn) sang văn bằng này",
    verifyGpaAtLeast(copied, { commit: other.commit, t: 350, ctx }) && !verify(copied, { t: 350 }));
  const sameG = commitGpa(342);
  check("chép bằng chứng của văn bằng khác cùng điểm", !verify(prove(342, 320, sameG.r)));
}
function modInv(a: bigint): bigint { let [x, b, e] = [1n, mod(a), L - 2n]; while (e > 0n) { if (e & 1n) x = mod(x * b); b = mod(b * b); e >>= 1n; } return x; }

console.log("== openingOf");
{
  const vc = (o: unknown) => ({ "vnu:openings": { "vnu:gpaCommit": o } });
  check("đúng dạng", JSON.stringify(openingOf(vc({ g: 342, r }))) === JSON.stringify({ g: 342, r }));
  check("thiếu hoặc sai dạng ⇒ null", [openingOf({}), openingOf(vc(undefined)), openingOf(vc({ g: 401, r })), openingOf(vc({ g: "342", r })),
    openingOf(vc({ g: 342, r: "ab" })), openingOf(vc({ g: 342 })), openingOf({ "vnu:openings": null })].every((x) => x === null));
}

console.log("== Vector độc lập (Python ⇄ TS)");
{
  const py = JSON.parse(readFileSync(fx("gpa-proof-vectors.json"), "utf8"));
  check("H và G của Python trùng TS", py.H === phex(H) && py.G === phex(G), [py.H, phex(H)]);
  check("tệp vector đủ ca", py.cases.length >= 7);
  for (const c of py.cases) {
    check(`vector Python ${c.name}: TS kiểm đạt`, verifyGpaAtLeast(c.proof, { commit: c.commit, t: c.t, ctx: c.ctx }));
    check(`vector Python ${c.name}: TS lập lại từ (g, r) và kiểm đạt`,
      verifyGpaAtLeast(proveGpaAtLeast({ g: c.g, r: c.r, t: c.t, ctx: c.ctx }), { commit: c.commit, t: c.t, ctx: c.ctx }));
  }
  // Chiều ngược lại: chạy Python ngay, trên tệp TS đã lập sẵn và trên bằng chứng vừa lập.
  const live = [[342, 320], [320, 320], [0, 0], [400, 0]].map(([g, t]) => {
    const c = commitGpa(g!);
    return { name: `live g=${g} t=${t}`, g, r: c.r, t, ctx, commit: c.commit, proof: proveGpaAtLeast({ g: g!, r: c.r, t: t!, ctx }) as unknown, valid: true };
  });
  live.push({ name: "live hỏng (đổi nonce)", g: 342, r, t: 320, ctx: { ...ctx, nonce: "khac" }, commit, proof: good, valid: false });
  const dir = mkdtempSync(join(tmpdir(), "gpa-vec-"));
  const run = (file: string) => { try { return execFileSync("python3", [fx("gen-gpa-proof-vectors.py"), "verify", file], { encoding: "utf8" }).trim(); } catch (e) { return `LỖI ${(e as { stdout?: string }).stdout ?? (e as Error).message}`; } };
  try {
    const f = join(dir, "live.json");
    writeFileSync(f, JSON.stringify({ G: phex(G), H: phex(H), cases: live }));
    const a = run(f), b = run(fx("gpa-proof-ts-vectors.json"));
    check("Python kiểm bằng chứng TS vừa lập (4 đạt, 1 hỏng đúng kỳ vọng)", a.startsWith("python: 5/5 "), a);
    check("Python kiểm tệp vector do TS lập (gpa-proof-ts-vectors.json)", /^python: (\d+)\/\1 /.test(b), b);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("== gpaTo100");
{
  const ok: [string, number][] = [["3.2", 320], ["3,20", 320], ["3", 300], [" 3.42 ", 342], ["3,42", 342], ["4.00", 400], ["4", 400], ["0", 0], ["0.01", 1], ["3.07", 307], ["3.7", 370], ["2.99", 299], ["3,6", 360]];
  for (const [s, v] of ok) check(`gpaTo100(${JSON.stringify(s)}) = ${v}`, gpaTo100(s) === v, gpaTo100(s));
  const bad = ["4.01", "4.1", "5", "-1", "3.421", "1e0", "3.4199999", "３.４２", "３", "", " ", "3.", ".5", "03.4", "3..4", "3,4,0", "abc", "3.4 0", "+3", "0x3", "NaN", "Infinity", "8.5"];
  for (const s of bad) check(`gpaTo100(${JSON.stringify(s)}) = null`, gpaTo100(s) === null, gpaTo100(s));
  check("so bằng số nguyên: 3,20 đúng là 320 (không phải 319.99…)", gpaTo100("3.20") === 320 && formatGpa(320) === "3,20" && formatGpa(7) === "0,07" && formatGpa(400) === "4,00");
}

console.log("== gpaThresholds: luôn đủ 4 mục, biên đúng");
{
  check("các mốc đúng đặc tả", GPA_MARKS.join() === "200,250,320,360");
  const names = GPA_MARKS.map(gpaClaimName).join();
  const wrong: string[] = [];
  for (let g = 0; g <= 400; g++) {
    const s = `${Math.floor(g / 100)}.${String(g % 100).padStart(2, "0")}`;
    const t = gpaThresholds(s);
    if (Object.keys(t).join() !== names || !GPA_MARKS.every((m) => t[gpaClaimName(m)] === g >= m)) wrong.push(s);
  }
  check("mọi GPA 0,00..4,00 (401 mức): đủ 4 mục, đúng/sai theo g ≥ mốc", wrong.length === 0, wrong.slice(0, 10));
  check("biên 3,20: đạt đúng tại 3,20, không đạt ở 3,19", gpaThresholds("3.20")["vnu:gpaGte320"] === true && gpaThresholds("3,19")["vnu:gpaGte320"] === false);
  check("điểm không đọc được ⇒ không có mục nào", ["", "8.5", "4.01", "abc"].every((s) => Object.keys(gpaThresholds(s)).length === 0));
}

console.log("== Thời gian (30 lượt, trung vị)");
{
  const med = (a: number[]) => a.sort((x, y) => x - y)[a.length >> 1]!;
  const tp: number[] = [], tv: number[] = [];
  for (let i = 0; i < 30; i++) {
    const a = performance.now(); const p = prove(342, 320);
    const b = performance.now(); const ok = verify(p);
    const c = performance.now();
    if (!ok) { check("lượt đo đạt", false); break; }
    tp.push(b - a); tv.push(c - b);
  }
  const P = med(tp), V = med(tv);
  console.log(`  lập: trung vị ${P.toFixed(1)} ms; kiểm: trung vị ${V.toFixed(1)} ms; cỡ bằng chứng ${JSON.stringify(good).length} byte`);
  // Trần rất rộng, chỉ để bắt hỏng nặng.
  check("lập và kiểm dưới 2 giây mỗi lần (trung vị)", P < 2000 && V < 2000, [P, V]);
}

console.log(`\nbằng chứng GPA: ${pass}/${pass + fail} đạt`);
process.exit(fail ? 1 : 0);
