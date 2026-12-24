// PROFILE: offline
// Ghep ma sinh vien voi vi (24/12/2026, docs/KE-HOACH-2026-12-24.md muc 5): hop tra loi mu theo dot o bang pair_boxes.
// Mo dot (don vi cap) -> nop MOT lan (khong dang nhap) -> doc theo trang, KHONG xoa -> dong hop sau khi luu.
//
//   cd tests && DB_NAME=vnu_trust_test API_BASE=http://localhost:4011/api node api/pairing.mjs
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomBytes } from "node:crypto";
import { guardBases } from "../lib/guard.mjs";
import { seedRole, sqlTest } from "../lib/seed.mjs";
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
const answer = (extra = {}) => ({ v: 1, alg: "A256GCM", epk: b64(32), iv: b64(12), ct: b64(700), ...extra });
const newId = () => randomBytes(16).toString("base64url");
const ids = (n) => Array.from({ length: n }, newId);
const newSecret = () => { const raw = randomBytes(32); return { readSecret: hex(raw), readHash: hex(sha3_256(raw)) }; };
const count = (batch) => Number(sqlTest(`SELECT count(*) FROM pair_boxes WHERE batch_id = '${batch}'`));
const expire = (batch, by = "1 second") => sqlTest(`UPDATE pair_boxes SET expires_at = now() - interval '${by}' WHERE batch_id = '${batch}'`);
const auditRows = () => Number(sqlTest("SELECT count(*) FROM audit_log"));

async function login(role) {
  const priv = ed25519.utils.randomPrivateKey(), pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0])));
  await call("/entities/register", { address, publicKeyHex: hex(pub), did: `did:vnu:${address}`, label: "Don vi cap" });
  if (role) seedRole(address, role);
  const ch = await call("/auth/challenge", { address });
  const signature = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
  return (await call("/auth/verify", { address, nonce: ch.data.data.nonce, signature })).data.data.token;
}
console.log(`\n=== Ghep ma sinh vien voi vi tren ${API} ===`);
const issuer = await login("issuer"), holder = await login();
const audit0 = auditRows();
async function open(n = 3, days = 14, tok = issuer) {
  const id = newId(), s = newSecret(), boxes = ids(n);
  return { id, boxes, ...s, r: await call("/issuer/pairings", { id, readHash: s.readHash, days, ids: boxes }, tok) };
}
const nop = (box, blob = answer()) => call(`/pairings/${box}/answer`, { blob });
const doc = (q, after = "", readSecret = q.readSecret) => call(`/pairings/${q.id}/read`, { readSecret, after });
const dong = (q, list, readSecret = q.readSecret) => call(`/pairings/${q.id}/close`, { readSecret, ids: list });

// (1) vong du
{
  const t0 = Date.now(), q = await open(3, 14);
  is("(1) mo dot 3 hop", q.r, 201);
  const left = (Date.parse(q.r.data?.data?.expiresAt) - t0) / 86_400_000;
  check("(1) han ~ 14 ngay, dung 3 hang", left > 13.99 && left < 14.01 && count(q.id) === 3 && q.r.data.data.count === 3, `${left} ${count(q.id)}`);
  const r0 = await doc(q);
  check("(1) chua ai nop => trang rong, next rong", r0.status === 200 && r0.data.data.items.length === 0 && r0.data.data.next === "", errOf(r0));
  const blob = answer();
  is("(1) nop khong dang nhap", await nop(q.boxes[0], blob), 201);
  is("(1) nop lan hai", await nop(q.boxes[0]), 409, /^Liên kết này đã được dùng$/);
  const r1 = await doc(q), r2 = await doc(q);
  const same = (r) => r.data?.data?.items.length === 1 && r.data.data.items[0].id === q.boxes[0] && r.data.data.items[0].blob.ct === blob.ct;
  check("(1) doc hai lan deu ra dung ban nop DAU: doc khong xoa", same(r1) && same(r2), errOf(r2));
  is("(1) bi mat sai: doc", await doc(q, "", newSecret().readSecret), 403, /^Bí mật đọc không đúng$/);
  is("(1) bi mat sai: dong", await dong(q, [q.boxes[0]], newSecret().readSecret), 403, /^Bí mật đọc không đúng$/);
  check("(1) bi mat sai khong xoa gi", count(q.id) === 3);
  const c = await dong(q, [q.boxes[0]]);
  check("(1) dong hop da luu => closed 1, con 2 hang", c.status === 200 && c.data.data.closed === 1 && count(q.id) === 2, errOf(c));
  check("(1) dong lai cung hop => closed 0 (lap lai duoc)", (await dong(q, [q.boxes[0]])).data?.data?.closed === 0);
  is("(1) nop vao hop da dong", await nop(q.boxes[0]), 404, /đã bị huỷ hoặc đã dùng xong/);
  await dong(q, [q.boxes[1]]);
  is("(1) lien ket bi huy truoc khi dung", await nop(q.boxes[1]), 404, /đã bị huỷ/);
  await dong(q, [q.boxes[2]]);
  is("(1) het hop => doc 404", await doc(q), 404, /^Đợt không tồn tại hoặc không còn hộp nào$/);
  check("(1) moi phan hoi no-store", [q.r, r1, c].every((x) => /no-store/.test(x.cc)));
}
// (2) dong thoi
for (let k = 1; k <= 3; k++) {
  const q = await open(1), blobs = Array.from({ length: 8 }, () => answer());
  const rs = await Promise.all(blobs.map((b) => nop(q.boxes[0], b)));
  const won = rs.findIndex((r) => r.status === 201);
  const got = (await doc(q)).data?.data?.items?.[0]?.blob?.ct;
  check(`(2.${k}) 8 luot nop dong thoi: dung mot 201, bay 409, ban giu lai la ban thang`, rs.filter((r) => r.status === 201).length === 1 && rs.filter((r) => r.status === 409).length === 7 && got === blobs[won].ct, rs.map((r) => r.status).join());
}
// (3) dot khac nhau khong dung cham nhau; trung ma
{
  const a = await open(2), b = await open(2);
  await nop(a.boxes[0]);
  check("(3) dong hop cua dot khac bang bi mat dung cua minh => closed 0", (await dong(b, [a.boxes[0]])).data?.data?.closed === 0 && count(a.id) === 2);
  check("(3) doc dot b khong thay tra loi cua dot a", (await doc(b)).data?.data?.items.length === 0);
  const s = newSecret();
  is("(3) trung ma dot", await call("/issuer/pairings", { id: a.id, readHash: s.readHash, days: 1, ids: ids(1) }, issuer), 409, /đã tồn tại/);
  const nid = newId();
  is("(3) mot ma hop da co", await call("/issuer/pairings", { id: nid, readHash: s.readHash, days: 1, ids: [newId(), a.boxes[1]] }, issuer), 409, /đã tồn tại/);
  check("(3) trung thi khong ghi hang nao", count(nid) === 0 && count(a.id) === 2);
  const same = newId();
  const rs = await Promise.all(Array.from({ length: 4 }, () => call("/issuer/pairings", { id: same, readHash: newSecret().readHash, days: 1, ids: ids(2) }, issuer)));
  check("(3) 4 luot mo dong thoi cung ma dot: dung mot 201", rs.filter((r) => r.status === 201).length === 1 && count(same) === 2, `${rs.map((r) => r.status).join()} ${count(same)}`);
}
// (4) het han va an han doc
{
  const q = await open(2);
  await nop(q.boxes[0]);
  expire(q.id);
  is("(4) nop khi het han", await nop(q.boxes[1]), 410, /^Liên kết đã hết hạn$/);
  check("(4) nop trong han, doc sau han => van co", (await doc(q)).data?.data?.items.length === 1);
  expire(q.id, "14 days 1 minute");
  is("(4) qua an han 14 ngay => 404", await doc(q), 404);
}
// (5) phan trang: 300 hop => 3 trang 128, 128, 44; khong trung, khong sot
{
  const q = await open(300);
  sqlTest(`UPDATE pair_boxes SET blob = '{"v":1}' WHERE batch_id = '${q.id}'`);
  const sizes = [], seen = [];
  for (let after = "", k = 0; k < 6; k++) { const r = (await doc(q, after)).data.data; sizes.push(r.items.length); seen.push(...r.items.map((x) => x.id)); after = r.next; if (!after) break; }
  check("(5) trang 128, 128, 44, du 300 hop khac nhau", sizes.join() === "128,128,44" && new Set(seen).size === 300 && seen.every((x) => q.boxes.includes(x)), sizes.join());
  const big = await open(1024);
  is("(5) dung tran 1024 hop", big.r, 201);
}
// (6) quyen va dau vao
{
  const s = newSecret(), ok = (o = {}) => ({ id: newId(), readHash: s.readHash, days: 7, ids: ids(2), ...o });
  const P = (b, t = issuer) => call("/issuer/pairings", b, t);
  is("(6) chua dang nhap", await P(ok(), null), 401);
  is("(6) khong phai don vi cap", await P(ok(), holder), 403, /issuer/);
  is("(6) truong la studentId", await P({ ...ok(), studentId: "22020001" }), 400, /studentId/);
  is("(6) days 0", await P(ok({ days: 0 })), 400, /1\.\.30/);
  is("(6) days 31", await P(ok({ days: 31 })), 400, /1\.\.30/);
  is("(6) khong hop nao", await P(ok({ ids: [] })), 400, /1\.\.1024/);
  is("(6) 1025 hop", await P(ok({ ids: ids(1025) })), 400, /1\.\.1024/);
  const d = newId();
  is("(6) hai hop trung ma", await P(ok({ ids: [d, d] })), 400, /ids\[1\]: mã hộp bị trùng/);
  is("(6) ma hop sai dang", await P(ok({ ids: ["22020001"] })), 400, /ids\[0\].*22 ký tự/);
  const q = await open(1), box = q.boxes[0];
  is("(6) nop kem truong la", await call(`/pairings/${box}/answer`, { blob: answer(), did: "x" }), 400, /did/);
  is("(6) blob kem truong la", await nop(box, answer({ studentId: "1" })), 400, /chỉ được có các trường/);
  is("(6) ban ma 2049 byte", await nop(box, answer({ ct: b64(2049) })), 400, /kích thước/);
  is("(6) thieu blob", await call(`/pairings/${box}/answer`, {}), 400, /blob: bắt buộc/);
  is("(6) after sai dang", await doc(q, "abc"), 400, /^after:/);
  is("(6) bi mat sai dang", await doc(q, "", "0x12"), 400, /readSecret/);
  is("(6) hop khong ton tai", await nop(newId()), 404);
  is("(6) dung tran 2048 byte, sau cac lan hong o tren", await nop(box, answer({ ct: b64(2048) })), 201);
}
// (7) khong luu danh tinh
{
  const cols = sqlTest("SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns WHERE table_name = 'pair_boxes'");
  check("(7) bang chi co ma hop, ma dot, bam bi mat, ban ma, han", cols === "batch_id,blob,expires_at,id,read_hash", cols);
  check("(7) khong them hang nao vao audit_log", auditRows() === audit0, `${audit0} -> ${auditRows()}`);
}
// (8) tran 20 dot cua mot tai khoan
{
  const t2 = await login("issuer"), rs = [];
  for (let i = 0; i < 21; i++) rs.push((await open(1, 1, t2)).r);
  check("(8) 20 dot dau duoc mo, dot 21 => 429", rs.slice(0, 20).every((r) => r.status === 201) && rs[20].status === 429 && /quá nhiều đợt ghép/.test(rs[20].data?.error ?? ""), errOf(rs[20]));
  check("(8) don vi khac khong bi anh huong", (await open(1)).r.status === 201);
}
console.log(`\n${pass}/${pass + fail} PASS`);
process.exit(fail ? 1 : 0);
