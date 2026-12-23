// PROFILE: offline
// Yeu cau xac minh (12/12/2026, docs/KE-HOACH-2026-12-12.md muc 2.A): hop tra loi mu o bang vp_requests.
// Tao (dang nhap) -> nop MOT lan (khong dang nhap; da co -> 409, het han -> 410) -> doc bang bi mat (doc xong xoa).
//
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4011/api node api/vp-request.mjs
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomBytes } from "node:crypto";
import { guardBases } from "../lib/guard.mjs";
import { sqlTest } from "../lib/seed.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE;
const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const call = async (p, b, t, method = "POST") => {
  const r = await fetch(API + p, {
    method, headers: { ...(b ? { "content-type": "application/json" } : {}), ...(t ? { authorization: "Bearer " + t } : {}) },
    body: b ? JSON.stringify(b) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => null), cc: r.headers.get("cache-control") ?? "" };
};
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok || !detail ? "" : "  -> " + detail}`); };
const errOf = (r) => `HTTP ${r.status} ${JSON.stringify(r.data?.error ?? r.data).slice(0, 160)}`;
const is = (name, r, code, re) => check(`${name} => ${code}`, r.status === code && (!re || re.test(r.data?.error ?? "")), errOf(r));

const b64 = (n) => randomBytes(n).toString("base64");
const answer = (extra = {}) => ({ v: 1, alg: "A256GCM", epk: b64(32), iv: b64(12), ct: b64(96), ...extra });
const newId = () => randomBytes(16).toString("base64url");
const newSecret = () => { const raw = randomBytes(32); return { readSecret: hex(raw), readHash: hex(sha3_256(raw)) }; };
const rows = (id) => Number(sqlTest(`SELECT count(*) FROM vp_requests WHERE id = '${id}'`));
const expire = (id, by = "1 second") => sqlTest(`UPDATE vp_requests SET expires_at = now() - interval '${by}' WHERE id = '${id}'`);
const auditRows = () => Number(sqlTest("SELECT count(*) FROM audit_log"));

async function login() {
  const priv = ed25519.utils.randomPrivateKey(), pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0])));
  await call("/entities/register", { address, publicKeyHex: hex(pub), did: `did:vnu:${address}`, label: "Ben xac minh" });
  const ch = await call("/auth/challenge", { address });
  const signature = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
  const vf = await call("/auth/verify", { address, nonce: ch.data.data.nonce, signature });
  return vf.data.data.token;
}

console.log(`\n=== Yeu cau xac minh: hop tra loi mu tren ${API} ===`);
const token = await login();
const audit0 = auditRows();
async function open(ttlSeconds = 300) {
  const id = newId(), s = newSecret();
  const r = await call("/vp-requests", { id, readHash: s.readHash, ttlSeconds }, token);
  return { id, ...s, r };
}

// --- (1) vong du: tao -> chua co -> nop -> doc -> xoa ---
{
  const t0 = Date.now();
  const q = await open(300);
  is("(1) tao hop tra loi", q.r, 201);
  const left = Date.parse(q.r.data?.data?.expiresAt) - t0;
  check("(1) expiresAt ~ 300 giay toi", left > 295_000 && left < 310_000, String(left));
  is("(1) tao lai cung id", await call("/vp-requests", { id: q.id, readHash: newSecret().readHash, ttlSeconds: 300 }, token), 409, /đã tồn tại/);
  const p = await call(`/vp-requests/${q.id}/read`, { readSecret: q.readSecret });
  check("(1) doc khi chua co tra loi => 200, blob null, hang con nguyen", p.status === 200 && p.data.data.blob === null && rows(q.id) === 1, errOf(p));
  const blob = answer();
  is("(1) nop khong dang nhap", await call(`/vp-requests/${q.id}/answer`, { blob }), 201);
  is("(1) nop lan hai", await call(`/vp-requests/${q.id}/answer`, { blob: answer() }), 409, /đã được trả lời/);
  const w = await call(`/vp-requests/${q.id}/read`, { readSecret: newSecret().readSecret });
  is("(1) doc bang bi mat sai", w, 403, /Bí mật đọc không đúng/);
  check("(1) bi mat sai khong lam mat tra loi, khong lo ban ma", rows(q.id) === 1 && !JSON.stringify(w.data).includes(blob.ct));
  const g = await call(`/vp-requests/${q.id}/read`, { readSecret: q.readSecret });
  check("(1) doc dung bi mat => dung ban ma cua lan nop DAU", g.status === 200 && JSON.stringify(Object.entries(g.data.data.blob).sort()) === JSON.stringify(Object.entries(blob).sort()), errOf(g));
  check("(1) doc xong hang bi xoa khoi CSDL", rows(q.id) === 0);
  is("(1) doc lai", await call(`/vp-requests/${q.id}/read`, { readSecret: q.readSecret }), 404);
  is("(1) nop sau khi da doc", await call(`/vp-requests/${q.id}/answer`, { blob: answer() }), 404);
  check("(1) moi phan hoi co Cache-Control no-store", [q.r, p, w, g].every((x) => /no-store/.test(x.cc)));
}

// --- (2) dong thoi: dung mot 201; dung mot luot doc nhan duoc ban ma ---
for (let round = 1; round <= 3; round++) {
  const q = await open();
  const blobs = Array.from({ length: 8 }, () => answer());
  const rs = await Promise.all(blobs.map((blob) => call(`/vp-requests/${q.id}/answer`, { blob })));
  const won = rs.map((r, i) => (r.status === 201 ? i : -1)).filter((i) => i >= 0);
  check(`(2.${round}) 8 luot nop dong thoi: dung mot 201, bay 409`, won.length === 1 && rs.filter((r) => r.status === 409).length === 7, rs.map((r) => r.status).join(","));
  const ds = await Promise.all(Array.from({ length: 8 }, () => call(`/vp-requests/${q.id}/read`, { readSecret: q.readSecret })));
  const got = ds.filter((r) => r.status === 200 && r.data.data.blob);
  check(`(2.${round}) 8 luot doc dong thoi: dung mot luot co ban ma, la ban da thang`, got.length === 1 && got[0].data.data.blob.ct === blobs[won[0]]?.ct, ds.map((r) => `${r.status}${r.data?.data?.blob ? "+" : ""}`).join(","));
}

// --- (3) het han ---
{
  const a = await open(), b = await open();
  expire(a.id);
  is("(3) nop khi het han", await call(`/vp-requests/${a.id}/answer`, { blob: answer() }), 410, /hết hạn/);
  check("(3) nop khi het han khong ghi ban ma", sqlTest(`SELECT blob IS NULL FROM vp_requests WHERE id = '${a.id}'`) === "t");
  is("(3) doc khi het han ma chua co tra loi", await call(`/vp-requests/${a.id}/read`, { readSecret: a.readSecret }), 410, /hết hạn/);
  // An han 10 phut chi cho viec DOC mot tra loi da nop trong han.
  const blobB = answer();
  await call(`/vp-requests/${b.id}/answer`, { blob: blobB });
  expire(b.id);
  is("(3) het han nhung bi mat sai => 403 (khong noi trang thai cho nguoi la)", await call(`/vp-requests/${b.id}/read`, { readSecret: newSecret().readSecret }), 403);
  is("(3) da co tra loi, qua han: nop them van 410", await call(`/vp-requests/${b.id}/answer`, { blob: answer() }), 410, /hết hạn/);
  const r = await call(`/vp-requests/${b.id}/read`, { readSecret: b.readSecret });
  check("(3) nop trong han, doc sau han 1 giay => 200 dung ban ma, kem inTime = true", r.status === 200 && r.data.data.blob?.ct === blobB.ct && r.data.data.inTime === true, errOf(r));
  const c = await open();
  await call(`/vp-requests/${c.id}/answer`, { blob: answer() });
  expire(c.id, "10 minutes 1 second");
  const late = await call(`/vp-requests/${c.id}/read`, { readSecret: c.readSecret });
  check("(3) qua an han 10 phut => 410, khong kem ban ma", late.status === 410 && !late.data?.data, errOf(late));
}

// --- (4) dau vao: truong la, dinh dang, kich thuoc, quyen ---
{
  const ok = () => ({ id: newId(), readHash: newSecret().readHash, ttlSeconds: 300 });
  is("(4) tao khi chua dang nhap", await call("/vp-requests", ok()), 401);
  is("(4) tao kem truong la `aud`", await call("/vp-requests", { ...ok(), aud: "did:vnu:0x1" }, token), 400, /aud/);
  is("(4) ttl 59", await call("/vp-requests", { ...ok(), ttlSeconds: 59 }, token), 400, /60\.\.3600/);
  is("(4) ttl 3601", await call("/vp-requests", { ...ok(), ttlSeconds: 3601 }, token), 400, /60\.\.3600/);
  is("(4) thieu ttl", await call("/vp-requests", { id: newId(), readHash: newSecret().readHash }, token), 400, /60\.\.3600/);
  is("(4) id 21 ky tu", await call("/vp-requests", { ...ok(), id: newId().slice(1) }, token), 400, /22 ký tự/);
  is("(4) readHash chu hoa", await call("/vp-requests", { ...ok(), readHash: "0x" + "AB".repeat(32) }, token), 400, /readHash/);
  const q = await open();
  const at = `/vp-requests/${q.id}/answer`;
  is("(4) nop kem truong la `holderDid`", await call(at, { blob: answer(), holderDid: "did:vnu:0x1" }), 400, /holderDid/);
  is("(4) blob kem truong la", await call(at, { blob: answer({ holder: "x" }) }), 400, /chỉ được có các trường/);
  is("(4) blob qua lon", await call(at, { blob: answer({ ct: b64(256 * 1024 + 1) }) }), 400, /kích thước/);
  is("(4) than qua 2 MB", await call(at, { blob: answer({ ct: b64(1_600_000) }) }), 413);
  is("(4) epk 31 byte", await call(at, { blob: answer({ epk: b64(31) }) }), 400, /epk/);
  is("(4) blob dung tran 256 KiB, sau cac lan hong o tren", await call(at, { blob: answer({ ct: b64(256 * 1024) }) }), 201);
  is("(4) doc kem truong la", await call(`/vp-requests/${q.id}/read`, { readSecret: q.readSecret, x: 1 }), 400, /x/);
  is("(4) bi mat sai dang", await call(`/vp-requests/${q.id}/read`, { readSecret: "0x12" }), 400, /readSecret/);
  is("(4) yeu cau khong ton tai: nop", await call(`/vp-requests/${newId()}/answer`, { blob: answer() }), 404);
  is("(4) yeu cau khong ton tai: doc", await call(`/vp-requests/${newId()}/read`, { readSecret: q.readSecret }), 404);
  is("(4) GET khong phai duong doc", await call(`/vp-requests/${q.id}/read`, null, token, "GET"), 404, /Không có tuyến/);
}

// --- (5) khong luu / khong ghi nhat ky danh tinh ---
{
  const cols = sqlTest("SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns WHERE table_name = 'vp_requests'");
  check("(5) bang chi co id, read_hash, blob, expires_at (khong co ai hoi, ai tra loi)", cols === "blob,expires_at,id,read_hash", cols);
  check("(5) khong them hang nao vao audit_log", auditRows() === audit0, `${audit0} -> ${auditRows()}`);
}

// --- (6) tran so hop dang mo cua mot tai khoan (dem trong bo nho) ---
{
  const t2 = await login();
  const keep = { id: newId(), ...newSecret() };
  const mk = (o = { id: newId(), readHash: newSecret().readHash }) => call("/vp-requests", { id: o.id, readHash: o.readHash, ttlSeconds: 300 }, t2);
  const rs = [];
  for (let i = 0; i < 51; i++) rs.push(await mk(i === 0 ? keep : undefined));
  check("(6) 50 hop dau duoc mo, hop thu 51 => 429", rs.slice(0, 50).every((r) => r.status === 201) && rs[50].status === 429 && /quá nhiều yêu cầu/.test(rs[50].data?.error ?? ""), `${rs.filter((r) => r.status === 201).length} x 201; cuoi: ${errOf(rs[50])}`);
  await call(`/vp-requests/${keep.id}/read`, { readSecret: keep.readSecret });
  check("(6) doc khi chua co tra loi khong tra cho", (await mk()).status === 429);
  await call(`/vp-requests/${keep.id}/answer`, { blob: answer() });
  const taken = await call(`/vp-requests/${keep.id}/read`, { readSecret: keep.readSecret });
  const again = [await mk(), await mk()].map((r) => r.status);
  check("(6) doc xong mot hop => co lai dung MOT cho", taken.data?.data?.inTime === true && again.join() === "201,429", again.join());
  check("(6) tai khoan khac khong bi anh huong", (await open()).r.status === 201);
}

// --- (7) luot don: chu ky ngan rieng (khong theo PURGE_INTERVAL_SEC mac dinh 3600), khong xoa trong an han ---
{
  const gone = await open(), grace = await open(), live = await open();
  expire(gone.id, "11 minutes"); expire(grace.id, "9 minutes");
  const t0 = performance.now();
  while (rows(gone.id) !== 0 && performance.now() - t0 < 75_000) await new Promise((ok) => setTimeout(ok, 1000));
  check("(7) hang qua an han bi don trong vong mot phut", rows(gone.id) === 0, `sau ${Math.round((performance.now() - t0) / 1000)} s van con`);
  check("(7) hang con trong an han va hang con han duoc giu", rows(grace.id) === 1 && rows(live.id) === 1, `${rows(grace.id)} ${rows(live.id)}`);
}

console.log(`\n${pass}/${pass + fail} PASS`);
process.exit(fail ? 1 : 0);
