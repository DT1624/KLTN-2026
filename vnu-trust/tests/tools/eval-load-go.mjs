/**
 * Thí nghiệm tải và quy mô dữ liệu cho khoá luận — backend Go, gói v2, CSDL cách ly, VERIFY_ONCHAIN=false.
 * Chạy qua eval/v2/run-go.sh (dựng CSDL + dịch vụ, ghim CPU, dọn khi xong).
 *
 *   (cd tests &&) node tools/eval-load-go.mjs setup     dựng đơn vị cấp, người học, 8 văn bằng (một lô), 4 liên kết chia sẻ k=1,2,4,8
 *   (cd tests &&) node tools/eval-load-go.mjs sweep     E: mức đồng thời × tuyến, ROUNDS lượt độc lập × N yêu cầu
 *   (cd tests &&) node tools/eval-load-go.mjs scale     D: nạp thêm 10^3..10^5 văn bằng + phong bì bằng SQL, đo ở c = 1, ROUNDS lượt
 *
 * Trạng thái (token, mã chia sẻ, vp) ở $OUT_DIR/state-go.json — chứa token phiên, xoá khi dọn.
 */
import { ed25519 } from "@noble/curves/ed25519";
import { seedRole } from "../lib/seed.mjs";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { fakeShareBlob } from "../lib/envelope.mjs";
import { didDoc } from "../lib/did-doc.mjs";
import { issueBatch, plainVp, fakeTx } from "../lib/batch-builder.mjs";

const API = process.env.API_BASE ?? "http://localhost:4021/api";
const OUT = process.env.OUT_DIR ?? ".";
const DB = process.env.EVAL_DB ?? "vnu_trust_eval";
const PG = process.env.PG_CONTAINER ?? "vnu_trust_postgres";
const PGUSER = process.env.DB_USER ?? "vnu_trust";
const ROUNDS = Number(process.env.ROUNDS ?? 10);
const N = Number(process.env.N ?? 1000);
const CONCS = (process.env.CONCS ?? "1,2,4,8,16,32,64").split(",").map(Number);
mkdirSync(OUT, { recursive: true });
const STATE = `${OUT}/state-go.json`;

const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]"
  : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const sha3 = (v) => hex(sha3_256(new TextEncoder().encode(typeof v === "string" ? v : canon(v))));
const q = (xs, p) => { const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * (s.length - 1) + 0.5))]; };
const median = (xs) => q(xs, 0.5);

async function call(m, p, b, t) {
  const r = await fetch(API + p, { method: m, headers: { ...(b ? { "content-type": "application/json" } : {}), ...(t ? { authorization: "Bearer " + t } : {}) }, body: b ? JSON.stringify(b) : undefined });
  return { status: r.status, data: await r.json().catch(() => null) };
}
async function actor(role, label) {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0x00])));
  const did = `did:vnu:${address}`;
  await call("POST", "/entities/register", { address, publicKeyHex: hex(pub), did, label });
  if (role !== "holder") seedRole(address, role, DB); // DESIGN_ROLE_UNIFY: dang ky luon la holder; vai tro offline gieo vao CSDL test
  const ch = await call("POST", "/auth/challenge", { address });
  const sig = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
  const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature: sig });
  const a = { priv, pub, address, did, token: vf.data.data.token };
  a.sign = (m) => hex(ed25519.sign(new TextEncoder().encode(m), priv));
  const doc = didDoc(did, pub); // SaveDID kiểm nội dung: cần tài liệu Multikey hợp lệ
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did" }, a.token);
  await call("POST", "/did/save", { did, documentCid: pin.data.data.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
  return a;
}

async function setup() {
  const issuer = await actor("issuer", "Truong do tai");
  const holder = await actor("holder", "Sinh vien do tai");
  const { b, r } = await issueBatch(call, API, issuer, holder, 8, { fields: { "vnu:fullName": "Nguyen Van A", "vnu:classification": "Gioi" } });
  if (r.status !== 201) throw new Error("cấp lô: " + r.status + " " + JSON.stringify(r.data).slice(0, 200));
  const shares = {};
  for (const k of [1, 2, 4, 8]) {
    const vp = plainVp(holder.did, b.docs.slice(0, k));
    const pres = await call("POST", "/holder/presentations", { vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(vp), proofValue: holder.sign(canon(vp)) }, holder.token);
    const token = pres.data?.data?.share?.token;
    if (!token) throw new Error("chia sẻ k=" + k + ": " + pres.status + " " + JSON.stringify(pres.data).slice(0, 200));
    const ok = (await call("POST", `/verify/share/${token}`, { vp })).data?.data?.overallValid;
    if (ok !== true) throw new Error("xác minh k=" + k + " không hợp lệ");
    shares[k] = { token, vp };
  }
  writeFileSync(STATE, JSON.stringify({ issuer: { address: issuer.address, did: issuer.did, token: issuer.token }, holder: { address: holder.address, did: holder.did, token: holder.token }, shares }));
  console.log("  setup xong: 1 lô 8 văn bằng, 4 liên kết chia sẻ (k=1,2,4,8), mọi bản trình bày hợp lệ");
}

function routes(s) {
  return {
    "GET /health": ["GET", "/health"],
    "GET /status (danh sách bit)": ["GET", `/status/${s.issuer.address}/revocation`],
    "GET /did/resolve": ["GET", `/did/resolve?did=${encodeURIComponent(s.holder.did)}`],
    "GET /auth/me": ["GET", "/auth/me", null, s.holder.token],
    "GET /inbox/scan": ["GET", "/inbox/scan?after=0&limit=100"],
    "POST /verify/share k=1": ["POST", `/verify/share/${s.shares[1].token}`, { vp: s.shares[1].vp }],
    "POST /verify/share k=8": ["POST", `/verify/share/${s.shares[8].token}`, { vp: s.shares[8].vp }],
  };
}

/** Bắn n yêu cầu với conc luồng; trả độ trễ từng yêu cầu thành công và số lỗi theo mã. */
async function fire([m, p, body, tok], n, conc) {
  const lat = []; const bad = {}; let next = 0;
  const payload = body ? JSON.stringify(body) : undefined;
  const headers = { ...(body ? { "content-type": "application/json" } : {}), ...(tok ? { authorization: "Bearer " + tok } : {}) };
  const t0 = performance.now();
  await Promise.all(Array.from({ length: conc }, async () => {
    while (next < n) {
      next++;
      const s = performance.now();
      try {
        const r = await fetch(API + p, { method: m, headers, body: payload });
        await r.arrayBuffer();
        if (r.status < 400) lat.push(performance.now() - s); else bad[r.status] = (bad[r.status] ?? 0) + 1;
      } catch { bad.net = (bad.net ?? 0) + 1; }
    }
  }));
  const wall = performance.now() - t0;
  return { n, conc, ok: lat.length, bad, rps: lat.length / (wall / 1000), p50: q(lat, 0.5), p95: q(lat, 0.95), p99: q(lat, 0.99), max: Math.max(...lat) };
}

async function sweep() {
  const s = JSON.parse(readFileSync(STATE, "utf8"));
  const R = routes(s);
  const rows = [];
  for (const [name, spec] of Object.entries(R)) {
    for (const conc of CONCS) {
      await fire(spec, Math.min(200, N), conc); // khởi động
      const rounds = [];
      for (let r = 0; r < ROUNDS; r++) rounds.push(await fire(spec, N, conc));
      const p95s = rounds.map((x) => x.p95), rpss = rounds.map((x) => x.rps);
      const mean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
      const sd = (xs) => Math.sqrt(mean(xs.map((x) => (x - mean(xs)) ** 2)));
      const row = { route: name, conc, rounds, p95: { median: median(p95s), min: Math.min(...p95s), max: Math.max(...p95s), cv: sd(p95s) / mean(p95s) },
        p50: { median: median(rounds.map((x) => x.p50)) }, rps: { median: median(rpss), cv: sd(rpss) / mean(rpss) },
        bad: rounds.reduce((a, x) => a + Object.values(x.bad).reduce((u, v) => u + v, 0), 0), over500: rounds.filter((x) => x.p95 > 500).length };
      rows.push(row);
      console.log(`  ${name.padEnd(26)} c=${String(conc).padStart(2)}  ${row.rps.median.toFixed(0).padStart(5)} yc/s  p50 ${row.p50.median.toFixed(1)}  p95 ${row.p95.median.toFixed(1)} ms (CV ${(row.p95.cv * 100).toFixed(0)}%)  lỗi ${row.bad}`);
    }
  }
  writeFileSync(`${OUT}/sweep-go.json`, JSON.stringify({ at: new Date().toISOString(), rounds: ROUNDS, n: N, concs: CONCS, cpu: { svc: process.env.CPUSET_SVC ?? null, load: process.env.CPUSET_LOAD ?? null }, rows }, null, 1));
}

const psql = (sql) => execFileSync("docker", ["exec", "-i", PG, "psql", "-U", PGUSER, "-d", DB, "-v", "ON_ERROR_STOP=1", "-q"], { input: sql });
function fill(from, to) {
  // Văn bằng độn của nhiều đơn vị cấp giả (mỗi đơn vị tối đa 100.000 chỉ số), kèm phong bì có thẻ hộp thư.
  psql(`
INSERT INTO credentials (vc_id, issuer_did, issuer_address, vc_type, content_hash, proof_value, issued_at, tx_hash, status_index, merkle_root, merkle_proof, anchor_tx_hash)
SELECT 'urn:uuid:' || gen_random_uuid(), 'did:vnu:' || a, a, 1,
       '0x' || md5(i::text) || md5((i+1)::text), repeat('ab', 64), now() - (i || ' seconds')::interval,
       '0x' || md5('t' || i) || md5('u' || i), i % 100000,
       '0x' || md5('r' || (i / 64)) || md5('s' || (i / 64)), '[]'::jsonb, '0x' || md5('t' || i) || md5('u' || i)
FROM (SELECT i, '0x' || lpad(to_hex(1000 + i / 100000), 64, 'f') AS a FROM generate_series(${from}, ${to - 1}) AS i) g;
INSERT INTO vc_envelopes (vc_id, envelope, inbox_tag, ack_hash)
SELECT c.vc_id, '{"v":1,"alg":"A256GCM","recipients":[]}'::jsonb, '0x' || md5(c.vc_id), '0x' || md5('a' || c.vc_id) || md5('b' || c.vc_id)
FROM credentials c LEFT JOIN vc_envelopes e ON e.vc_id = c.vc_id WHERE e.vc_id IS NULL;
ANALYZE credentials; ANALYZE vc_envelopes;`);
}
async function scale() {
  const s = JSON.parse(readFileSync(STATE, "utf8"));
  const R = routes(s);
  const pick = ["GET /status (danh sách bit)", "GET /inbox/scan", "POST /verify/share k=1", "POST /verify/share k=8", "GET /did/resolve"];
  const levels = [0, 1000, 10000, 100000];
  const out = []; let have = 0;
  for (const lv of levels) {
    if (lv > have) { const t = performance.now(); fill(have, lv); console.log(`  nạp ${lv - have} văn bằng + phong bì (${((performance.now() - t) / 1000).toFixed(1)} s)`); have = lv; }
    const maxSeq = Number(execFileSync("docker", ["exec", PG, "psql", "-U", PGUSER, "-d", DB, "-At", "-c", "SELECT coalesce(max(seq),0) FROM vc_envelopes"]).toString().trim());
    const specs = { ...Object.fromEntries(pick.map((k) => [k, R[k]])), "GET /inbox/scan (đuôi)": ["GET", `/inbox/scan?after=${Math.max(0, maxSeq - 100)}&limit=100`] };
    // Danh sách bit của đơn vị độn đầu tiên: có min(lv, 100000) văn bằng — đo chi phí dựng danh sách theo số văn bằng của đơn vị.
    if (lv > 0) specs["GET /status (đơn vị độn)"] = ["GET", `/status/0x${"f".repeat(61)}3e8/revocation`];
    for (const [name, spec] of Object.entries(specs)) {
      await fire(spec, 50, 1);
      const rounds = []; for (let r = 0; r < ROUNDS; r++) rounds.push(await fire(spec, 200, 1));
      const row = { level: lv, route: name, p50: median(rounds.map((x) => x.p50)), p95: median(rounds.map((x) => x.p95)), p95min: Math.min(...rounds.map((x) => x.p95)), p95max: Math.max(...rounds.map((x) => x.p95)), bad: rounds.reduce((a, x) => a + Object.values(x.bad).reduce((u, v) => u + v, 0), 0) };
      out.push(row);
      console.log(`  ${String(lv).padStart(6)} bản ghi  ${name.padEnd(26)} p50 ${row.p50.toFixed(2)}  p95 ${row.p95.toFixed(2)} ms  lỗi ${row.bad}`);
    }
  }
  writeFileSync(`${OUT}/scale-go.json`, JSON.stringify({ at: new Date().toISOString(), rounds: ROUNDS, perRound: 200, rows: out }, null, 1));
}

const phase = process.argv[2];
if (phase === "setup") await setup();
else if (phase === "sweep") await sweep();
else if (phase === "scale") await scale();
else { console.error("pha: setup | sweep | scale"); process.exit(2); }
