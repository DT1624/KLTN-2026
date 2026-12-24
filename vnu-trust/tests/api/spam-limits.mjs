// PROFILE: offline
// GUARD: none - tu bat dich vu rieng tren cong va CSDL <DB_NAME>_sp cua minh, khong nhan URL dich vu tu ben ngoai (DB_NAME bi kiem la CSDL thu)
// Tran chong goi spam va can tai nguyen (TASK 150.8/150.13; docs/API.md "Tran chong goi spam"). Bo nay TU BAT dich vu Go rieng
// (nghiem ngat, fullnode gia co trang thai, may chu Pinata + gateway GIA) tren CSDL rieng <DB_NAME>_sp; profile chi de co Postgres.
// Tai lieu ghim do CHINH ma giao dien dung (frontend/src/lib/didProfile.ts, approvalVc.ts) de bat hoi quy chan nham luong that.
// Pha A chay voi moi tran o gia tri MAC DINH; cac pha sau ha tran de cham toi.
//
//   cd tests && DB_NAME=vnu_trust_test DB_PASSWORD=... node api/spam-limits.mjs [A B ...]
import { Account } from "@aptos-labs/ts-sdk";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { once } from "node:events";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { tsImport } from "tsx/esm/api";
import { startFakeChain, hexOf, REAL_PKG } from "../fakes/fake-chain-v3.mjs";
import { addrOf, canonical, sha3, rnd, cidOf, errOf, plainVp, registerDidOnChain } from "../lib/v3svc.mjs";
import { fakeShareBlob } from "../lib/envelope.mjs";

const { buildDidDocument } = await tsImport("../../frontend/src/lib/didProfile.ts", import.meta.url);
const { buildApprovalVc } = await tsImport("../../frontend/src/lib/approvalVc.ts", import.meta.url);

const BASE_DB = process.env.DB_NAME ?? "vnu_trust_test";
if (!/^vnu_trust_(test|mut)[a-z0-9_]*$/.test(BASE_DB)) { console.error(`tu choi chay: DB_NAME=${BASE_DB} khong phai CSDL kiem thu`); process.exit(2); }
const DBN = `${BASE_DB}_sp`;
const PG = process.env.PG_CONTAINER ?? "vnu_trust_postgres";
const DB_USER = process.env.DB_USER ?? "vnu_trust";
const PORT = 4198 + Number(process.env.MUT_PORT_OFFSET ?? 0);
const API = `http://localhost:${PORT}/api`;
const GO_DIR = fileURLToPath(new URL("../../backend-go/", import.meta.url));
const SCHEMA = readFileSync(new URL("../../db/schema.sql", import.meta.url), "utf8");
const PJWT = "jwt-bi-mat-" + randomBytes(8).toString("hex");

const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok: !!ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : `  -> ${String(detail).slice(0, 400)}`}`);
};
/** Cho toi khi `cond` dung (hoi lai theo nhip); het `timeout` thi tra false de ca kiem tu bao do. */
function until(cond, { timeout = 10000, every = 100 } = {}) {
  return new Promise((done) => {
    const t0 = performance.now();
    let busy = false;
    const h = setInterval(async () => {
      if (busy) return;
      busy = true;
      let ok = false;
      try { ok = !!(await cond()); } catch { /* chua dat */ }
      busy = false;
      if (ok || performance.now() - t0 > timeout) { clearInterval(h); done(ok); }
    }, every);
  });
}
const psql = (db, args, input) => execFileSync("docker", ["exec", "-i", PG, "psql", "-U", DB_USER, "-d", db, "-v", "ON_ERROR_STOP=1", "-qAt", ...args],
  { input, stdio: ["pipe", "pipe", "pipe"] }).toString().trim();
const sql = (q) => psql(DBN, ["-c", q]);

// ---------- Pinata + gateway gia ----------
const P = { mode: "ok", pinHits: 0, gw: {}, hits: {}, delay: 0, gwMode: "ok" };
const srv = http.createServer((req, res) => {
  let b = ""; req.on("data", (c) => (b += c)); req.on("end", async () => {
    const send = (code, body) => { res.writeHead(code, { "content-type": "application/json" }); res.end(typeof body === "string" ? body : JSON.stringify(body)); };
    if (req.method === "POST") {
      if (P.mode === "error") return send(500, { error: `jwt ${PJWT} gateway ${GW}/abc` });
      if (P.mode === "drop") return req.socket.destroy();
      P.pinHits++;
      const cid = cidOf(); P.gw[cid] = JSON.parse(b).pinataContent;
      return send(200, { IpfsHash: cid, PinSize: b.length });
    }
    const cid = req.url.split("/").pop();
    P.hits[cid] = (P.hits[cid] ?? 0) + 1;
    const reply = () => {
      if (P.gwMode === "500") return send(500, { error: "down" });
      if (P.gwMode === "drop") return req.socket.destroy();
      return cid in P.gw ? send(200, P.gw[cid]) : send(404, { error: "nf" });
    };
    return P.delay ? setTimeout(() => reply(), P.delay) : reply();
  });
});
await new Promise((r, e) => { srv.once("error", e); srv.listen(0, "127.0.0.1", r); });
const PHOST = `127.0.0.1:${srv.address().port}`;
const GW = `http://${PHOST}/ipfs`;

// ---------- dich vu ----------
const work = mkdtempSync(join(tmpdir(), "spam-limits-"));
const BIN = join(work, "srv");
const JWT = randomBytes(48).toString("hex");
let svc = null, svcLog = "", chain = null;
async function stopSvc() {
  if (!svc || svc.exitCode !== null) { svc = null; return; }
  const gone = once(svc, "exit");
  svc.kill("SIGTERM");
  const hard = setTimeout(() => svc?.kill("SIGKILL"), 8000);
  await gone;
  clearTimeout(hard);
  svc = null;
}
/** Dich vu sach (khong ke thua .env, khong tran nao dat san). `extra` chi gom cac tran can ha. */
async function startSvc(extra = {}) {
  await stopSvc();
  const keep = Object.fromEntries(["PATH", "HOME", "DB_HOST", "DB_PORT", "DB_PASSWORD"].filter((k) => process.env[k] !== undefined).map((k) => [k, process.env[k]]));
  const env = { ...keep, PORT: String(PORT), DB_NAME: DBN, DB_USER, JWT_SECRET: JWT, CONTRACT_ADDRESS: REAL_PKG, VERIFY_ONCHAIN: "true", CHAIN_FULLNODE: chain.base,
    IPFS_PROVIDER: "pinata", PINATA_JWT: PJWT, PINATA_API_URL: `http://${PHOST}`, IPFS_GATEWAY: GW, LOG_LEVEL: "info", TRUST_PROXY_HOPS: "1", CHAIN_WATCH_INTERVAL_SEC: "0", REGISTER_DAILY_TOTAL: "0",
    // Han muc theo tuyen (con so dang duoc chinh) tat o day; bo nay kiem cac tran tai nguyen, dat ro qua `extra`.
    ...Object.fromEntries("WALLET AUTH_ADDR IPFS_READ BOX_READ BOX_CREATE ANSWER PIN PRESENTATION SHARE_VERIFY VERIFY_RECORD WRITE ITEMS".split(" ").map((n) => [n + "_RATE_PER_MIN", "0"])), ...extra };
  svcLog = "";
  const p = spawn(BIN, [], { cwd: work, env, stdio: ["ignore", "pipe", "pipe"] });
  p.stdout.on("data", (d) => (svcLog += d)); p.stderr.on("data", (d) => (svcLog += d));
  svc = p;
  let up = false;
  await until(async () => p.exitCode !== null || (up = (await fetch(`${API}/health`)).ok), { timeout: 60000 });
  if (up) { svcLog = ""; return; }
  throw new Error(`dich vu khong len: ${svcLog.slice(-600)}`);
}
function fresh() {
  psql("postgres", ["-c", `DROP DATABASE IF EXISTS ${DBN} WITH (FORCE)`, "-c", `CREATE DATABASE ${DBN}`]);
  psql(DBN, ["-f", "-"], SCHEMA);
  P.mode = "ok"; P.gwMode = "ok"; P.delay = 0; P.pinHits = 0; P.hits = {};
}

async function call(method, path, body, token, ip) {
  const r = await fetch(API + path, {
    method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(token ? { authorization: "Bearer " + token } : {}), ...(ip ? { "x-forwarded-for": ip } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const t = await r.text();
  let data; try { data = JSON.parse(t); } catch { data = t.slice(0, 200); }
  return { status: r.status, data, raw: t, retry: r.headers.get("retry-after") };
}
const show = (r) => `HTTP ${r.status} ${errOf(r)} retry=${r.retry}`;
const retryOk = (r) => Number(r.retry) >= 1;
let ipSeq = 0;
const sha3Bytes = (b) => "0x" + createHash("sha3-256").update(b).digest("hex");
const nextIp = () => { ipSeq++; return `100.${(ipSeq >> 16) & 255}.${(ipSeq >> 8) & 255}.${ipSeq & 255}`; };

/** Vi nhu giao dien dung (UnlockedWallet rut gon). */
const walletOf = (acct, address) => {
  const publicKeyHex = acct.publicKey.toString();
  return { address, did: `did:vnu:${address}`, publicKeyHex, keyPair: { privateKey: acct.privateKey.toUint8Array(), publicKeyHex, address } };
};
async function login(a) {
  const ch = await call("POST", "/auth/challenge", { address: a.address }, null, a.ip);
  if (ch.status !== 200) throw new Error("challenge: " + show(ch));
  const signature = a.acct.sign(new TextEncoder().encode(ch.data.data.message)).toString();
  const vf = await call("POST", "/auth/verify", { address: a.address, nonce: ch.data.data.nonce, signature, publicKeyHex: a.wallet.publicKeyHex }, null, a.ip);
  if (vf.status !== 200) throw new Error("verify: " + show(vf));
  a.token = vf.data.data.token;
}
async function actor({ chainDid = false } = {}) {
  const acct = Account.generate(), address = addrOf(acct);
  const a = { acct, address, did: `did:vnu:${address}`, wallet: walletOf(acct, address), ip: nextIp() };
  if (chainDid) registerDidOnChain(chain, address);
  const reg = await call("POST", "/entities/register", { address, publicKeyHex: a.wallet.publicKeyHex, did: a.did, label: "Kiem thu spam" }, null, a.ip);
  if (reg.status !== 201) throw new Error("dang ky: " + show(reg));
  await login(a);
  return a;
}
const pin = (a, json, name = "t") => call("POST", "/ipfs/pin", { json, name }, a.token, a.ip);
const didOf = (a, extra = {}) => ({ ...buildDidDocument({ did: a.wallet.did, publicKeyHex: a.wallet.publicKeyHex }), ...extra });
const approval = (signer, subject, o = {}) => buildApprovalVc({ wallet: signer.wallet, subjectAddress: subject.address, subjectDid: subject.did, vcTypeMask: 3,
  expiresAt: 1900000000, name: "Truong Dai hoc Cong nghe " + randomUUID(), code: "UET", approvedAt: new Date().toISOString(), ...o }).doc;
const size = (d) => Buffer.byteLength(canonical(d));

// ---------- pha ----------
const PHASES = {
  async A() {
    console.log("\n=== A. Luong ghim that voi tran MAC DINH (tai lieu do ma giao dien dung) ===");
    fresh(); await startSvc();
    const u = await actor(), sub = await actor(), admin = await actor(), member = await actor();
    let r = await pin(u, didOf(u));
    check("A1 dang ky DID: ghim tai lieu buildDidDocument -> 201", r.status === 201, show(r));
    const doc1 = didOf(u);
    r = await call("POST", "/did/save", { did: u.did, documentCid: (await pin(u, doc1)).data.data.cid, documentHash: sha3(doc1), docJson: doc1, txHash: registerDidOnChain(chain, u.address, { hash: sha3(doc1) }) }, u.token, u.ip);
    const profile = { name: "Vien Dao tao ".padEnd(200, "x"), code: "C".repeat(64), role: "issuer", grantedBy: admin.address, grantedByRole: "admin", grantedAt: "2026-01-01T00:00:00Z", roleVersion: 1, approvalCid: cidOf() };
    const doc2 = buildDidDocument({ did: u.did, publicKeyHex: u.wallet.publicKeyHex, prev: doc1, profile });
    r = await pin(u, doc2);
    check(`A2 cap nhat ho so (${size(doc2)} byte) -> 201`, r.status === 201 && size(doc2) < 32768, show(r));
    for (const [label, signer, o] of [["admin phe duyet don vi", admin, {}], ["root vi don phe duyet", admin, { code: undefined }],
      ["thanh vien hoi dong (issuer = dia chi multisig)", member, { issuerAddress: addrOf(Account.generate()) }], ["uy quyen cap duoi", u, {}]]) {
      const d = approval(signer, sub, o);
      r = await pin(signer, d, "delegation-" + sub.address.slice(0, 10));
      check(`A3 ${label}: chung thu buildApprovalVc (${size(d)} byte) -> 201`, r.status === 201, show(r));
      if (r.status === 201) {
        const g = await call("GET", `/approvals/${r.data.data.cid}`);
        check(`A3 ${label}: GET /approvals doc lai dung ban da ghim`, g.status === 200 && canonical(g.data.data) === canonical(d), show(g));
      }
    }
    const big = approval(admin, sub, { name: "Đại học Quốc gia Hà Nội ".repeat(100), code: "M".repeat(500) });
    r = await pin(admin, big);
    check(`A4 chung thu ten rat dai tieng Viet (${size(big)} byte, < 32 KiB) -> 201`, r.status === 201 && size(big) < 32768, show(r));

    console.log("\n-- A5 doi khoa roi dang nhap lai va ghim");
    const k = await actor({ chainDid: true });
    const old = { ...k }, before = didOf(k);
    r = await pin(k, before);
    check("A5 truoc khi doi khoa: ghim 201", r.status === 201, show(r));
    const k1 = Account.generate();
    chain.tx(k.address, "key_history::rotate_key", [old.wallet.publicKeyHex, k1.publicKey.toString(), "0x00", "0x00"]);
    k.acct = k1; k.wallet = walletOf(k1, k.address);
    await login(k);
    const after = buildDidDocument({ did: k.did, publicKeyHex: k.wallet.publicKeyHex, prev: before });
    r = await pin(k, after);
    check("A5 sau doi khoa + dang nhap lai: ghim tai lieu khoa moi 201", r.status === 201, show(r));
    r = await pin(k, approval(k, sub));
    check("A5 sau doi khoa: chung thu ky bang khoa MOI 201", r.status === 201, show(r));
    r = await pin(k, approval(old, sub));
    check("A5 chung thu ky bang khoa CU (phien moi) -> 403", r.status === 403, show(r));
    r = await pin(old, approval(old, sub, { code: "x" }));
    check("A5 phien cu (khoa cu) -> 401", r.status === 401, show(r));

    console.log("\n-- A6 tu choi");
    const FDID = /^Chỉ ghim được DID Document của chính tài khoản đang đăng nhập$/, FVC = /^Chỉ ghim được chứng thư uỷ quyền do chính bạn ký$/;
    const hitsBefore = P.pinHits;
    r = await pin(u, didOf(sub));
    check("A6 DID Document cua nguoi khac -> 403", r.status === 403 && FDID.test(errOf(r)), show(r));
    r = await pin(u, approval(admin, sub));
    check("A6 chung thu nguoi khac ky -> 403", r.status === 403 && FVC.test(errOf(r)), show(r));
    const tam = approval(u, sub); tam.credentialSubject.vcTypeMask = 255;
    r = await pin(u, tam);
    check("A6 chung thu bi sua sau khi ky -> 403", r.status === 403 && FVC.test(errOf(r)), show(r));
    const { proof: _p, ...bare } = approval(u, sub);
    r = await pin(u, bare);
    check("A6 chung thu khong proof -> 403", r.status === 403 && FVC.test(errOf(r)), show(r));
    r = await pin(u, didOf(sub, { type: ["VerifiableCredential", "VNUDelegationCredential"] }));
    check("A6 tai lieu vua la DID nguoi khac vua gan type chung thu -> 403", r.status === 403, show(r));
    check("A6 cac yeu cau bi tu choi khong goi Pinata", P.pinHits === hitsBefore, `${hitsBefore} -> ${P.pinHits}`);
    const same = didOf(u, { again: 1 });
    const p1 = await pin(u, same), h1 = P.pinHits, p2 = await pin(u, same);
    check("A7 ghim lai cung noi dung: 201, cung CID, khong goi Pinata", p1.status === 201 && p2.status === 201 && p1.data.data.cid === p2.data.data.cid && P.pinHits === h1, `${show(p1)} | ${show(p2)} hits ${h1}->${P.pinHits}`);
  },

  async B() {
    console.log("\n=== B. Han ngach ghim (PIN_DAILY_PER_WALLET=3, PIN_DAILY_TOTAL=5) ===");
    fresh(); await startSvc({ PIN_DAILY_PER_WALLET: "3", PIN_DAILY_TOTAL: "5" });
    const a = await actor(), b = await actor(), c = await actor();
    const d = (x, i) => didOf(x, { i });
    P.mode = "error";
    let r = await pin(a, d(a, 0));
    check("B1 Pinata loi -> 502 cau chung", r.status === 502 && errOf(r) === "Không ghim được nội dung lên IPFS, thử lại sau" && !r.raw.includes(PJWT) && !r.raw.includes(PHOST), show(r));
    check("B1 log co dong canh bao nhung khong chua JWT / dia chi cong", /Pinata trả lỗi/.test(svcLog) && !svcLog.includes(PJWT) && !svcLog.includes(PHOST), svcLog.slice(-500));
    P.mode = "drop";
    r = await pin(a, d(a, 0));
    check("B1 Pinata dut ket noi -> 502, log khong lo dia chi/JWT", r.status === 502 && !r.raw.includes(PHOST) && /không gọi được Pinata/.test(svcLog) && !svcLog.includes(PHOST) && !svcLog.includes(PJWT), show(r) + svcLog.slice(-400));
    P.mode = "ok";
    const st = [];
    for (const i of [1, 2, 3]) st.push((await pin(a, d(a, i))).status);
    check("B2 sau 2 lan loi van du 3 luot (loi duoc tra luot)", st.join() === "201,201,201", st);
    r = await pin(a, d(a, 4));
    check("B2 luot thu 4 cua mot vi -> 429 + Retry-After", r.status === 429 && /^Bạn đã ghim quá nhiều nội dung hôm nay \(tối đa 3\)/.test(errOf(r)) && retryOk(r), show(r));
    const h = P.pinHits;
    r = await pin(a, d(a, 1));
    check("B3 het luot van ghim lai duoc noi dung cu, khong goi Pinata", r.status === 201 && P.pinHits === h, show(r));
    const s2 = [(await pin(b, d(b, 1))).status, (await pin(b, d(b, 2))).status];
    check("B4 vi thu hai dung not 2 luot tong", s2.join() === "201,201", s2);
    r = await pin(c, d(c, 1));
    check("B4 tran tong -> 503 + Retry-After", r.status === 503 && errOf(r) === "Hệ thống đã đạt giới hạn ghim trong ngày, thử lại sau" && retryOk(r), show(r));
    await startSvc({ PIN_DAILY_PER_WALLET: "3" });
    await login(a);
    const n = P.pinHits;
    const rs = await Promise.all(Array.from({ length: 20 }, (_, i) => pin(a, d(a, 100 + i))));
    const cnt = (s) => rs.filter((x) => x.status === s).length;
    check("B5 20 yeu cau song song: dung 3 lan 201, con lai 429, Pinata goi 3 lan", cnt(201) === 3 && cnt(429) === 17 && P.pinHits - n === 3, `${rs.map((x) => x.status)} pin=${P.pinHits - n}`);
  },

  async C() {
    console.log("\n=== C. Doc IPFS: dem, gop luot, gioi han dong thoi, kich thuoc, khong lo cong ===");
    fresh(); await startSvc({ IPFS_FETCH_MAX_BYTES: "262144", IPFS_GATEWAY_CONCURRENCY: "4", PIN_MAX_BYTES: "32768" });
    const u = await actor(), sub = await actor();
    const big = await pin(u, didOf(u, { pad: "x".repeat(33000) }));
    check("C0 ghim qua tran (PIN_MAX_BYTES=32768) -> 413", big.status === 413 && /vượt giới hạn 32768 byte/.test(errOf(big)), show(big));
    const put = (doc) => { const cid = cidOf(); P.gw[cid] = doc; return cid; };
    const get = (cid, p = "ipfs") => call("GET", `/${p}/${cid}`, null, null, nextIp());
    let cid = put(didOf(u));
    await get(cid); let r = await get(cid);
    check("C1 noi dung cong khai duoc dem (1 luot tai)", r.status === 200 && P.hits[cid] === 1, `${show(r)} hits=${P.hits[cid]}`);
    cid = put(approval(u, sub));
    await get(cid, "approvals"); r = await get(cid, "approvals");
    check("C1 chung thu uy quyen duoc dem", r.status === 200 && P.hits[cid] === 1, `${show(r)} hits=${P.hits[cid]}`);
    cid = put({ bimat: "du lieu rieng" });
    await get(cid); r = await get(cid);
    check("C2 noi dung khong cong khai: khong tra ra, khong vao dem (2 luot tai)", r.status === 404 && !r.raw.includes("du lieu rieng") && P.hits[cid] === 2, `${show(r)} hits=${P.hits[cid]}`);
    cid = put(didOf(u, { pad: "x".repeat(300 * 1024) }));
    r = await get(cid);
    check("C3 qua 256 KiB -> 502, khong dem", r.status === 502 && errOf(r) === `Nội dung CID ${cid} vượt quá 262144 byte`, show(r));
    cid = put(didOf(u, { pad: "x".repeat(200 * 1024) }));
    r = await get(cid);
    check("C3 200 KiB van doc duoc", r.status === 200, show(r));
    P.delay = 500;
    cid = put(didOf(u));
    let rs = await Promise.all(Array.from({ length: 30 }, () => get(cid)));
    check("C4 30 yeu cau song song cung CID: 1 luot tai, tat ca 200", rs.every((x) => x.status === 200) && P.hits[cid] === 1, `${rs.map((x) => x.status)} hits=${P.hits[cid]}`);
    const cids = Array.from({ length: 20 }, () => put(didOf(u)));
    rs = await Promise.all(cids.map((c) => get(c)));
    const ok = rs.filter((x) => x.status === 200).length, busy = rs.filter((x) => x.status === 503);
    check("C5 20 CID khac nhau cung luc: toi da 4 luot tai, con lai 503 + Retry-After", ok === 4 && busy.length === 16 && busy.every((x) => retryOk(x) && errOf(x) === "Hệ thống đang bận đọc nội dung IPFS, thử lại sau"), rs.map((x) => x.status));
    P.delay = 0;
    r = await get(cids.find((c, i) => rs[i].status === 503));
    check("C5 het ban thi doc duoc (503 khong bi dem thanh loi)", r.status === 200, show(r));
    for (const mode of ["500", "drop"]) {
      P.gwMode = mode;
      r = await get(cidOf());
      check(`C6 cong ${mode} -> 502 cau chung khong co URL`, r.status === 502 && errOf(r) === "Không đọc được nội dung từ IPFS, thử lại sau" && !r.raw.includes(PHOST), show(r));
    }
    r = await get(cidOf(), "approvals");
    check("C6 /approvals khi cong loi: khong lo URL", !r.raw.includes(PHOST) && !r.raw.includes(PJWT), show(r));
    P.gwMode = "ok";
    check("C7 log dich vu khong chua dia chi cong / JWT", svcLog.length > 0 && !svcLog.includes(PHOST) && !svcLog.includes(PJWT), svcLog.split("\n").filter((l) => l.includes(PHOST) || l.includes(PJWT)).join(" | "));
  },

  async D() {
    console.log("\n=== D. Chia se, ket qua xac minh: tran do dai va so luong ===");
    fresh(); await startSvc({ SHARE_MAX_ACTIVE_PER_WALLET: "2", VERIFY_RECORD_DAILY_PER_WALLET: "2" });
    const u = await actor(), v = await actor();
    const vp = plainVp(u.did, [{ id: "urn:uuid:" + randomUUID() }]);
    const share = (o = {}, a = u) => call("POST", "/holder/presentations", { vpId: `urn:uuid:${randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3(vp), proofValue: "a".repeat(128), ...o }, a.token, a.ip);
    for (const f of ["proofValue", "verifierDid", "challenge"]) {
      const r = await share({ [f]: (f === "verifierDid" ? "did:vnu:" : "") + "a".repeat(257) });
      check(`D1 ${f} qua 256 ky tu -> 400`, r.status === 400 && errOf(r) === `${f}: tối đa 256 ký tự`, show(r));
    }
    let r = await share({ proofValue: "a".repeat(256), challenge: "c".repeat(256) });
    check("D1 dung 256 ky tu van tao duoc", r.status === 201, show(r));
    const t1 = r.data?.data?.share?.token;
    r = await share();
    check("D2 lien ket thu 2 -> 201", r.status === 201, show(r));
    const t2 = r.data?.data?.share?.token;
    r = await share();
    check("D2 lien ket thu 3 -> 429 + Retry-After + cau", r.status === 429 && /^Bạn đang có quá nhiều liên kết chia sẻ còn hạn \(tối đa 2\)/.test(errOf(r)) && retryOk(r), show(r));
    check("D2 nguoi khac khong bi anh huong", (await share({}, v)).status === 201);
    const del = await call("DELETE", `/holder/shares/${t1}`, null, u.token, u.ip);
    r = await share();
    check("D3 thu hoi mot lien ket thi tao lai duoc", r.status === 201, `${show(del)} | ${show(r)}`);
    sql(`UPDATE share_tokens SET expires_at = now() - interval '1 second' WHERE token = '${t2}'`);
    r = await share();
    check("D3 lien ket het han thi tao lai duoc", r.status === 201, show(r));
    const t3 = r.data?.data?.share?.token;

    const longId = plainVp(u.did, [{ id: "urn:uuid:" + "a".repeat(260) }]);
    r = await call("POST", `/verify/share/${t3}`, { vp: longId }, null, nextIp());
    check("D4 id van bang qua 256 ky tu -> 400", r.status === 400 && errOf(r) === "id văn bằng: tối đa 256 ký tự", show(r));
    const rec = () => call("POST", `/verify/share/${t3}/record`, { vp }, v.token, v.ip);
    const st = [await rec(), await rec(), await rec()];
    check("D5 luu ket qua: 2 lan dau thanh cong, lan 3 -> 429 + Retry-After", st[0].status < 300 && st[1].status < 300 && st[2].status === 429 && /^Bạn đã lưu quá nhiều kết quả xác minh hôm nay \(tối đa 2\)/.test(errOf(st[2])) && retryOk(st[2]), st.map(show).join(" | "));
    check("D6 log che token chia se (6 ky tu dau)", svcLog.includes(`/api/verify/share/${t3.slice(0, 6)}…`) && !svcLog.includes(t3) && !svcLog.includes(t1) && svcLog.includes(`/api/holder/shares/${t1.slice(0, 6)}…`), svcLog.split("\n").filter((l) => l.includes("share")).slice(-4).join(" | "));
    const tag = "0x" + randomBytes(32).toString("hex");
    await call("POST", `/inbox/${tag}/ack`, { ackSecret: rnd() }, null, nextIp());
    check("D6 log che the hop thu", svcLog.includes(`/api/inbox/${tag.slice(0, 6)}…/ack`) && !svcLog.includes(tag), svcLog.split("\n").filter((l) => l.includes("inbox")).join(" | "));

    await startSvc({ SHARE_MAX_TOTAL_BYTES: "1000" });
    sql("DELETE FROM share_tokens"); sql("DELETE FROM share_blobs");
    await login(u);
    const seq = [];
    for (let i = 0; i < 12; i++) { r = await share(); seq.push(r.status); if (r.status !== 201) break; }
    check("D7 tong byte chia se cham tran -> 503 'Kho chia sẻ đang đầy' + Retry-After", seq[0] === 201 && r.status === 503 && errOf(r) === "Kho chia sẻ đang đầy, thử lại sau" && retryOk(r), `${seq} ${show(r)}`);
  },

  async E() {
    console.log("\n=== E. Hop tra loi yeu cau xac minh: tran toan he thong ===");
    fresh(); await startSvc({ VP_REQUEST_MAX_OPEN_TOTAL: "3", VP_REQUEST_MAX_TOTAL_BYTES: "600" });
    const u = await actor(), w = await actor();
    const b64 = (n) => randomBytes(n).toString("base64");
    const open = async (a) => {
      const id = randomBytes(16).toString("base64url");
      const r = await call("POST", "/vp-requests", { id, readHash: rnd(), ttlSeconds: 300 }, a.token, a.ip);
      return { id, r };
    };
    const q = [await open(u), await open(u), await open(w)];
    check("E1 3 hop dau -> 201", q.every((x) => x.r.status === 201), q.map((x) => show(x.r)));
    let r = (await open(w)).r;
    check("E1 hop thu 4 -> 503 + Retry-After + cau", r.status === 503 && errOf(r) === "Hệ thống đang có quá nhiều yêu cầu xác minh đang mở, thử lại sau" && retryOk(r), show(r));
    const ans = (id) => call("POST", `/vp-requests/${id}/answer`, { blob: { v: 1, alg: "A256GCM", epk: b64(32), iv: b64(12), ct: b64(96) } }, null, nextIp());
    const a1 = await ans(q[0].id), a2 = await ans(q[1].id), a3 = await ans(q[2].id);
    check("E2 tong byte tra loi cham tran -> 503 'Kho trả lời đang đầy' + Retry-After", a1.status === 201 && a2.status === 201 && a3.status === 503 && errOf(a3) === "Kho trả lời đang đầy, thử lại sau" && retryOk(a3), [a1, a2, a3].map(show).join(" | "));
    sql(`UPDATE vp_requests SET expires_at = now() - interval '1 hour' WHERE id IN ('${q[0].id}','${q[1].id}')`);
    console.log("  ... cho luot don moi phut");
    await until(() => sql("SELECT count(*) FROM vp_requests") === "1", { timeout: 75000, every: 1000 });
    r = (await open(u)).r;
    check("E3 het han va duoc don thi tao lai duoc", r.status === 201, `${show(r)} hang=${sql("SELECT count(*) FROM vp_requests")}`);
  },

  async F() {
    console.log("\n=== F. Spam tuyen chuoi cong khai (tran dat ro, fullnode cham 150 ms) ===");
    const LIM = { PUBLIC_CHAIN_RATE_PER_MIN: "120", PUBLIC_CHAIN_BURST: "40", PUBLIC_CHAIN_TOTAL_PER_MIN: "1200", PUBLIC_CHAIN_TOTAL_BURST: "240",
      PUBLIC_CHAIN_CONCURRENCY: "3", PUBLIC_CHAIN_QUEUE: "64", REGISTER_RATE_PER_MIN: "30", REGISTER_BURST: "30", REGISTER_TOTAL_PER_MIN: "300" };
    fresh(); await startSvc(LIM);
    const victim = await actor(), u = await actor();
    const vdoc = didOf(victim);
    const vcid = (await pin(victim, vdoc)).data.data.cid;
    const tx = registerDidOnChain(chain, victim.address, { cid: vcid, hash: sha3(vdoc) });
    let r = await call("POST", "/did/save", { did: victim.did, documentCid: vcid, documentHash: sha3(vdoc), docJson: vdoc, txHash: tx }, victim.token, victim.ip);
    check("F0 luu DID nan nhan", r.status === 201, show(r));
    const q = (addr) => call("GET", `/did/by-address/${addr}`, null, null, nextIp());
    const base = await q(victim.address), none = await q(addrOf(Account.generate()));
    check("F0 nen: nan nhan 200, dia chi la khac han", base.status === 200 && none.status !== 503, `${show(base)} | ${show(none)}`);
    chain.state.viewDelay = 150;
    let stop = false;
    const seen = {};
    const flood = Array.from({ length: 150 }, async () => {
      while (!stop) {
        const x = await q(addrOf(Account.generate()));
        seen[x.status] = (seen[x.status] ?? 0) + 1;
        if (x.status === 503 && (!retryOk(x) || errOf(x) !== "Hệ thống đang bận, thử lại sau")) seen.bad = show(x);
      }
    });
    await until(() => (seen[429] ?? 0) + (seen[503] ?? 0) > 0 && chain.state.inflight > 0);
    const t0 = Date.now();
    let writeOk = true, detail = "";
    try {
      await login(u);
      const d = didOf(u);
      const p = await pin(u, d);
      const s = await call("POST", "/did/save", { did: u.did, documentCid: p.data?.data?.cid, documentHash: sha3(d), docJson: d, txHash: registerDidOnChain(chain, u.address, { cid: p.data?.data?.cid, hash: sha3(d) }) }, u.token, u.ip);
      writeOk = p.status === 201 && s.status === 201; detail = `${show(p)} | ${show(s)}`;
    } catch (e) { writeOk = false; detail = e.message; }
    const dt = Date.now() - t0;
    check(`F1 trong luc spam: dang nhap + ghim + luu DID van chay (${dt} ms)`, writeOk && dt < 10000, detail);
    const vr = [];
    for (let i = 0; i < 30; i++) vr.push(await q(victim.address));
    stop = true; await Promise.all(flood);
    chain.state.viewDelay = 0;
    console.log("  phan bo ma khi spam:", JSON.stringify(seen), " nan nhan:", [...new Set(vr.map((x) => x.status))].join(","));
    check("F2 qua tai ra 503 (co Retry-After, dung cau)", seen[503] > 0 && !seen.bad, JSON.stringify(seen));
    check("F3 DID co that: chi 200 dung tai lieu hoac 503, KHONG 'khong ton tai'", vr.every((x) => x.status === 503 || (x.status === 200 && canonical(x.data.data.document) === canonical(vdoc))), vr.map(show).join(" | "));
    check("F3 spam chi nhan ma cua dia chi chua co DID hoac 429/503", Object.keys(seen).every((k) => ["429", "503", String(none.status)].includes(k)), JSON.stringify(seen));
    await startSvc(LIM);
    const one = [];
    for (let i = 0; i < 60; i++) one.push(await call("GET", `/did/by-address/${addrOf(Account.generate())}`, null, null, `6.6.6.${i}, 203.0.113.9`));
    const lim = one.filter((x) => x.status === 429);
    check("F4 doi phan tu XFF dau khong lach duoc han muc tuyen chuoi (mot IP that: 429 sau ~40)", lim.length >= 10 && lim.every(retryOk) && one.slice(0, 40).every((x) => x.status !== 429), one.map((x) => x.status).join(","));
    const v6 = [];
    for (let i = 0; i < 60; i++) v6.push((await call("GET", `/did/by-address/${addrOf(Account.generate())}`, null, null, `2001:db8:5:6::${(i + 1).toString(16)}`)).status);
    check("F5 IPv6 doi dia chi trong cung /64 khong lach duoc han muc", v6.filter((s) => s === 429).length >= 10, v6.join(","));
    check("F5 IP khac van duoc phuc vu", (await q(victim.address)).status === 200);
    const regs = [];
    for (let i = 0; i < 45; i++) regs.push(await call("POST", "/entities/register", {}, null, "198.51.100.77"));
    const rl = regs.filter((x) => x.status === 429);
    check("F6 ghi danh: mot IP qua 30/phut -> 429 + Retry-After", rl.length >= 10 && rl.every(retryOk) && regs.slice(0, 30).every((x) => x.status === 400), regs.map((x) => x.status).join(","));
  },

  async G() {
    console.log("\n=== G. Xo theo vi / challenge / ma hop; fullnode qua tai khong thanh 'khong ton tai' ===");
    fresh(); await startSvc({ WALLET_RATE_PER_MIN: "5", WALLET_BURST: "3" });
    const v = await actor(), w = await actor();
    const enc = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const [h, body] = v.token.split(".");
    const forged = [`${h}.${body}.${enc("chu-ky-gia")}`, `${enc({ alg: "none" })}.${body}.`];
    const me = (tok, ip) => call("GET", "/auth/me", null, tok, ip);
    const seen = [];
    for (let i = 0; i < 20; i++) seen.push((await me(forged[i % 2], v.ip)).status);
    check("G1 token gia mang dia chi nan nhan -> 401, khong phai 429", seen.every((x) => x === 401), seen);
    const mine = [];
    for (let i = 0; i < 3; i++) mine.push((await me(v.token, v.ip)).status);
    check("G1 xo cua nan nhan con nguyen (3 luot 200)", mine.join() === "200,200,200", mine);
    let r = await me(v.token, nextIp());
    check("G2 vi vuot muc -> 429 + Retry-After (doi IP khong lach duoc)", r.status === 429 && retryOk(r) && errOf(r) === "Quá nhiều yêu cầu, thử lại sau", show(r));
    check("G2 vi khac cung IP khong bi anh huong", (await me(w.token, v.ip)).status === 200);

    await startSvc({ AUTH_ADDR_RATE_PER_MIN: "6", AUTH_ADDR_BURST: "3", BOX_READ_RATE_PER_MIN: "5", BOX_READ_BURST: "2" });
    const u = await actor(), atk = nextIp(), ch = [];
    for (let i = 0; i < 10; i++) ch.push((await call("POST", "/auth/challenge", { address: u.address }, null, atk)).status);
    check("G3 spam challenge mot dia chi tu mot IP -> 429", ch.filter((x) => x === 429).length >= 5, ch);
    r = await call("POST", "/auth/challenge", { address: u.address }, null, nextIp());
    check("G3 chu vi o IP khac van xin duoc challenge (xo gom ca IP)", r.status === 200, show(r));
    const raw = randomBytes(32), id = randomBytes(16).toString("base64url");
    r = await call("POST", "/vp-requests", { id, readHash: sha3Bytes(raw), ttlSeconds: 300 }, u.token, u.ip);
    check("G4 mo hop tra loi -> 201", r.status === 201, show(r));
    const read = (secret, ip) => call("POST", `/vp-requests/${id}/read`, { readSecret: secret }, null, ip);
    const bx = [];
    for (let i = 0; i < 8; i++) bx.push((await read("0x" + randomBytes(32).toString("hex"), atk)).status);
    check("G4 do bi mat mot hop tu mot IP -> 429", bx.filter((x) => x === 429).length >= 4, bx);
    r = await read("0x" + raw.toString("hex"), nextIp());
    check("G4 nguoi giu bi mat o IP khac van doc duoc (xo gom ca IP)", r.status === 200, show(r));

    await startSvc();
    const d = await actor(), doc = didOf(d);
    const cid = (await pin(d, doc)).data.data.cid;
    r = await call("POST", "/did/save", { did: d.did, documentCid: cid, documentHash: sha3(doc), docJson: doc, txHash: registerDidOnChain(chain, d.address, { cid, hash: sha3(doc) }) }, d.token, d.ip);
    check("G5 luu DID -> 201", r.status === 201, show(r));
    const other = await actor({ chainDid: true }); // co DID tren chuoi, KHONG co trong chi muc
    for (const status of [429, 500]) {
      for (const fn of ["get_did_by_owner", "get_did"]) chain.state.rl.set(fn, { left: 1000, status });
      // ban dem danh tinh con han thi tra "chain": cho toi khi dich vu phai hoi lai chuoi.
      await until(async () => (await call("GET", `/did/by-address/${d.address}`, null, null, nextIp())).data?.data?.source === "cache", { timeout: 15000, every: 500 });
      const a = await call("GET", `/did/by-address/${d.address}`, null, null, nextIp());
      const b = await call("GET", `/did/by-address/${other.address}`, null, null, nextIp());
      const c = await call("GET", `/did/resolve?did=${encodeURIComponent(other.did)}`, null, null, nextIp());
      check(`G5 fullnode ${status}: DID co trong chi muc -> ban chi muc (cache)`, a.status === 200 && a.data.data.source === "cache" && canonical(a.data.data.document) === canonical(doc), show(a));
      check(`G5 fullnode ${status}: DID chi co tren chuoi -> 502, KHONG 404`, b.status === 502 && c.status === 502, `${show(b)} | ${show(c)}`);
      chain.state.rl.clear();
    }
  },
};

const asked = process.argv.slice(2).filter((x) => x in PHASES);
const want = asked.length ? asked : Object.keys(PHASES);
try {
  chain = await startFakeChain({ port: 0, contract: REAL_PKG, root: "0x1" });
  execFileSync("go", ["build", "-o", BIN, "./cmd/server"], { cwd: GO_DIR, env: { ...process.env, GOFLAGS: "-mod=mod" }, stdio: ["ignore", "inherit", "inherit"] });
  for (const k of want) {
    try { await PHASES[k](); }
    catch (e) { check(`pha ${k} chay het khong ngoai le`, false, String(e?.stack ?? e).split("\n").slice(0, 4).join(" | ")); }
  }
} finally {
  await stopSvc();
  chain?.close?.(); srv.close(); srv.closeAllConnections?.();
  try { psql("postgres", ["-c", `DROP DATABASE IF EXISTS ${DBN} WITH (FORCE)`]); } catch { /* de lai */ }
  rmSync(work, { recursive: true, force: true });
}
const bad = rows.filter((r) => !r.ok).length;
console.log(`\nTran chong spam: ${rows.length - bad}/${rows.length} dat`);
process.exit(bad || !rows.length ? 1 : 0);
