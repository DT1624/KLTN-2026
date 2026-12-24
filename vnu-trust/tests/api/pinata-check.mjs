// PROFILE: pinata-fake
// KIEM DAC TA docs/DESIGN_ROLE_UNIFY.md S5: IPFS_PROVIDER=pinata voi may chu Pinata + gateway GIA (co dem goi).
// Chi con backend Go (bai hoc #7: moi kich ban dung tai khoan RIENG). Bo nay KHONG dung fullnode gia (VERIFY_ONCHAIN=false), nen khong phai doi theo
// goi v3 (giu nguyen noi dung, chay tren dich vu v3 dat 44/44). Backend phai khoi dong voi:
//   IPFS_PROVIDER=pinata PINATA_JWT=fake-jwt-test PINATA_API_URL=http://127.0.0.1:$PINATA_PORT
//   IPFS_GATEWAY=http://127.0.0.1:$PINATA_PORT/ipfs   (VERIFY_ONCHAIN=false, CSDL test)
// KHONG goi Pinata that. JWT gia la ASCII: tieu de HTTP khong chua chu co dau (fetch cua Node se nem loi).
//
//   cd tests && DB_NAME=vnu_trust_test PINATA_PORT=4192 API_BASE=http://localhost:4012/api node api/pinata-check.mjs
import http from "node:http";
import { randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { didDoc as didDocLib } from "../lib/did-doc.mjs";
import { guardBases } from "../lib/guard.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE;
const PORT = Number(process.env.PINATA_PORT ?? 4192);
const JWT = process.env.PINATA_JWT_EXPECT ?? "fake-jwt-test";
const DBN = process.env.DB_NAME ?? "vnu_trust_test";
if (DBN === "vnu_trust") { console.error("tu choi chay tren CSDL dev vnu_trust"); process.exit(2); }

const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]"
  : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const sha3 = (v) => hex(sha3_256(new TextEncoder().encode(canon(v))));
const B32 = "abcdefghijklmnopqrstuvwxyz234567";
// CIDv1 base32 dung hinh dang: "b" + 58 ky tu [a-z2-7] (bai hoc #4)
const fakeCid = () => "b" + Array.from(randomBytes(58), (x) => B32[x % 32]).join("");

const sql = (q) => execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
  "-d", DBN, "-v", "ON_ERROR_STOP=1", "-Atc", q], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();

// ---------------- may chu Pinata + gateway gia ----------------
const st = { pinMode: "ok", pinCid: null, pinHits: 0, pinLast: null, pinProblems: [], gwHits: {}, gwStore: {}, gwMode: "ok" };
const srv = http.createServer((req, res) => {
  let b = ""; req.on("data", (c) => b += c); req.on("end", () => {
    const send = (code, body, raw = false) => { res.writeHead(code, { "content-type": "application/json" }); res.end(raw ? body : JSON.stringify(body)); };
    if (req.method === "POST" && req.url === "/pinning/pinJSONToIPFS") {
      st.pinHits++;
      st.pinProblems = [];
      if (req.headers.authorization !== `Bearer ${JWT}`) st.pinProblems.push("Authorization=" + req.headers.authorization);
      let j = null; try { j = JSON.parse(b); } catch { st.pinProblems.push("than khong phai JSON"); }
      if (j) {
        if (!j.pinataContent || typeof j.pinataContent !== "object") st.pinProblems.push("thieu pinataContent");
        if (j.pinataOptions?.cidVersion !== 1) st.pinProblems.push("pinataOptions.cidVersion != 1");
      }
      st.pinLast = j;
      switch (st.pinMode) {
        case "401": return send(401, { error: "invalid jwt" });
        case "429": return send(429, { error: "rate limited" });
        case "500": return send(500, { error: "boom" });
        case "cid-abc": return send(200, { IpfsHash: "abc", PinSize: 3 });
        case "cid-empty": return send(200, { IpfsHash: "", PinSize: 0 });
        case "cid-short": return send(200, { IpfsHash: "b" + "a".repeat(10), PinSize: 3 });
        case "cid-missing": return send(200, { PinSize: 3 });
        case "cid-upper": return send(200, { IpfsHash: "b" + "A".repeat(58), PinSize: 3 });
        case "json-broken": return send(200, "{not json", true);
        default: {
          st.pinCid = fakeCid();
          if (j?.pinataContent && !st.noGwStore) st.gwStore[st.pinCid] = j.pinataContent;
          return send(200, { IpfsHash: st.pinCid, PinSize: Buffer.byteLength(b), Timestamp: new Date().toISOString() });
        }
      }
    }
    const m = req.method === "GET" && req.url.match(/^\/ipfs\/([^/?]+)$/);
    if (m) {
      st.gwHits[m[1]] = (st.gwHits[m[1]] ?? 0) + 1;
      if (st.gwMode === "429") return send(429, { error: "rate limited" });
      if (st.gwMode === "500") return send(500, { error: "gateway down" });
      if (st.gwMode === "html") { res.writeHead(200, { "content-type": "text/html" }); return res.end("<html>not json</html>"); }
      return m[1] in st.gwStore ? send(200, st.gwStore[m[1]]) : send(404, { error: "not found" });
    }
    send(404, { error: "route la " + req.url });
  });
});
await new Promise((r, e) => { srv.once("error", e); srv.listen(PORT, "127.0.0.1", r); });

// ---------------- khung ----------------
const call = async (m, p, body, t) => {
  const r = await fetch(API + p, {
    method: m,
    headers: { ...(body ? { "content-type": "application/json" } : {}), ...(t ? { authorization: "Bearer " + t } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => null) };
};
const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  → ${detail}` : ""}`);
};
const errOf = (r) => `HTTP ${r.status} ${JSON.stringify(r.data?.error ?? r.data).slice(0, 200)}`;
// Phan hoi loi: { success:false, data:null, error:"<thong diep>" } (ca hai backend)
const msg = (r) => String(typeof r.data?.error === "string" ? r.data.error : (r.data?.error?.message ?? ""));

async function actor() {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0x00])));
  const did = `did:vnu:${address}`;
  const reg = await call("POST", "/entities/register", { address, publicKeyHex: hex(pub), did, label: "Pinata check " + address.slice(2, 8) });
  if (reg.status !== 201) throw new Error("dang ky: " + errOf(reg));
  const ch = await call("POST", "/auth/challenge", { address });
  const sig = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
  const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature: sig });
  return { address, did, pub, token: vf.data.data.token };
}
const didDocOf = (a) => didDocLib(a.did, a.pub);
const putObject = (cid, doc) => sql(`INSERT INTO ipfs_objects (cid, content) VALUES ('${cid}', '${JSON.stringify(doc).replace(/'/g, "''")}'::jsonb)`);

try {
  console.log(`\n=== Pinata gia (S5) tren ${API}, may chu gia :${PORT} ===`);
  const me = await actor();
  // Dac ta doi (137.5 #6A): /ipfs/pin chi nhan DID Document (id "did:" + @context) hoac chung thu uy quyen; JSON tuy y -> 400.
  const payload = { "@context": ["https://www.w3.org/ns/did/v1"], id: me.did, hello: "pinata", n: Math.floor(Math.random() * 1e9), nested: { z: 1, a: [1, 2] } };

  // --- Ghim ---
  console.log("\n-- Ghim");
  st.pinMode = "ok";
  const ok = await call("POST", "/ipfs/pin", { json: payload, name: "pin-check" }, me.token);
  check("Ghim thanh cong -> 201", ok.status === 201, errOf(ok));
  check("CID tra ve = CID cua Pinata va dung dang CIDv1 (b + 58 [a-z2-7])",
    ok.data?.data?.cid === st.pinCid && /^b[a-z2-7]{58}$/.test(ok.data?.data?.cid ?? ""), `cid=${ok.data?.data?.cid}`);
  check("Pinata nhan Bearer dung JWT, pinataContent, cidVersion=1", st.pinHits === 1 && st.pinProblems.length === 0 && canon(st.pinLast?.pinataContent) === canon(payload) && st.pinLast?.pinataMetadata?.name === "pin-check",
    st.pinProblems.join("; ") || `hits=${st.pinHits}`);
  check("url = gateway/cid", ok.data?.data?.url === `http://127.0.0.1:${PORT}/ipfs/${st.pinCid}`, String(ok.data?.data?.url));
  check("size = PinSize cua Pinata", typeof ok.data?.data?.size === "number" && ok.data.data.size > 0, String(ok.data?.data?.size));
  // Dac ta doi (66.1): truoc day khang dinh KHONG co ban sao -- chinh la loi (gateway cong cong 429 cho IP may chu).
  // Nay ghim o che do pinata ghi kem noi dung vao ipfs_objects (write-through).
  check("ghim pinata ghi kem ban sao vao ipfs_objects (write-through)", sql(`SELECT count(*) FROM ipfs_objects WHERE cid = '${st.pinCid}'`) === "1"
    && canon(JSON.parse(sql(`SELECT content FROM ipfs_objects WHERE cid = '${st.pinCid}'`))) === canon(payload));
  const before = st.pinHits;
  const noAuth = await call("POST", "/ipfs/pin", { json: payload, name: "x" });
  check("Khong dang nhap -> 401 va KHONG goi Pinata", noAuth.status === 401 && st.pinHits === before, errOf(noAuth));

  // moi loi -> 502 + thong diep. Ghi lai de so TS/Go (tham chieu: ca hai in ra cung chuoi).
  // DOI DAC TA (TASK 150.8, F8; docs/API.md "Tran chong goi spam"): loi Pinata khong con tra nguyen van "Pinata tra <ma>: <than>" (lo than
  // tra loi cua ben thu ba); client chi nhan mot cau chung, chi tiet (da che JWT/URL) nam trong log. Truoc: ^Pinata tra 401: {...}$ (62.13).
  const PINFAIL = /^Không ghim được nội dung lên IPFS, thử lại sau$/;
  const errCases = [
    ["401", PINFAIL, "Pinata 401"],
    ["429", PINFAIL, "Pinata 429"],
    ["500", PINFAIL, "Pinata 500"],
    ["cid-abc", /^Pinata trả CID không hợp lệ$/, "CID 'abc'"],
    ["cid-empty", /^Pinata trả CID không hợp lệ$/, "CID rong"],
    ["cid-short", /^Pinata trả CID không hợp lệ$/, "CID 'b'+10 ky tu"],
    ["cid-missing", /^Pinata trả CID không hợp lệ$/, "thieu IpfsHash"],
    ["cid-upper", /^Pinata trả CID không hợp lệ$/, "CID viet hoa"],
    ["json-broken", /^Phản hồi Pinata không đọc được$/, "JSON hong"],
  ];
  for (const [mode, re, label] of errCases) {
    st.pinMode = mode;
    const r = await call("POST", "/ipfs/pin", { json: { ...payload, mode }, name: "pin-err" }, me.token);
    check(`Loi ${label} -> 502, thong diep dung`, r.status === 502 && r.data?.success === false && re.test(msg(r)), errOf(r));
    check(`Loi ${label} -> khong lo JWT`, !JSON.stringify(r.data).includes(JWT));
  }
  st.pinMode = "ok";

  // --- Doc ---
  console.log("\n-- Doc (S5: ipfs_objects truoc, gateway sau)");
  const docA = didDocOf(await actor()); const cidA = fakeCid(); putObject(cidA, docA);
  const gA = await call("GET", `/ipfs/${cidA}`);
  check("CID co trong ipfs_objects -> 200 dung noi dung", gA.status === 200 && canon(gA.data?.data) === canon(docA), errOf(gA));
  check("... va KHONG goi gateway (dem = 0)", (st.gwHits[cidA] ?? 0) === 0, `dem=${st.gwHits[cidA] ?? 0}`);

  const cidB = fakeCid(); st.gwStore[cidB] = didDocOf(await actor());
  const gB = await call("GET", `/ipfs/${cidB}`);
  check("CID khong co trong bang -> goi gateway, 200 dung noi dung", gB.status === 200 && canon(gB.data?.data) === canon(st.gwStore[cidB]) && st.gwHits[cidB] === 1, `${errOf(gB)} dem=${st.gwHits[cidB]}`);

  const cidC = fakeCid(); st.gwMode = "500";
  const gC = await call("GET", `/ipfs/${cidC}`);
  // DOI DAC TA (TASK 150.8, F8): loi cong tra cau chung (khong ma trang thai cua cong, khong URL); truoc: "Gateway IPFS tra <ma> cho CID <cid>".
  const GWFAIL = "Không đọc được nội dung từ IPFS, thử lại sau";
  check("Gateway 500 -> 502 cau chung", gC.status === 502 && msg(gC) === GWFAIL && st.gwHits[cidC] === 1, errOf(gC));
  const cidD = fakeCid(); st.gwMode = "html";
  const gD = await call("GET", `/ipfs/${cidD}`);
  // Siet (62.13): so thong diep CHINH XAC voi Go ipfs.go:219 (khong chi 502). Da bo co PINATA_SKIP_HTML: khong con duong lam ca nay luon xanh.
  check("Gateway tra khong phai JSON -> 502 'Nội dung CID <cid> không phải JSON hợp lệ'", gD.status === 502 && msg(gD) === `Nội dung CID ${cidD} không phải JSON hợp lệ`, errOf(gD));
  st.gwMode = "ok";
  const cidE = fakeCid();
  const gE = await call("GET", `/ipfs/${cidE}`);
  check("CID khong ton tai o ca hai -> 502 tu gateway 404", gE.status === 502 && msg(gE) === GWFAIL && st.gwHits[cidE] === 1, errOf(gE));
  const gBad = await call("GET", `/ipfs/abc`);
  check("CID sai dang -> 400 va KHONG goi gateway", gBad.status === 400 && !("abc" in st.gwHits), errOf(gBad));


  // --- 66.1: ghi kem (write-through). Loi that o he thong trien khai: Pinata chi ghim, backend khong giu ban sao,
  // moi lan doc goi gateway cong cong, gateway tra 429 cho IP may chu => document=null, integrityOk=null.
  // Gateway gia o day tra 429 cho MOI GET va KHONG luu ban ghim (noGwStore): chi ban sao trong ipfs_objects moi doc duoc.
  console.log("\n-- Ghim roi doc khi gateway 429 (write-through)");
  st.gwMode = "429"; st.noGwStore = true; st.pinMode = "ok";
  // DOI DAC TA (TASK 150.8, F2): chi ghim DID Document cua CHINH nguoi dang nhap, nen chu tai lieu tu ghim (truoc: `me` ghim ho).
  const wt = await actor(); const wtDoc = didDocOf(wt);
  const wp = await call("POST", "/ipfs/pin", { json: wtDoc, name: "wt" }, wt.token);
  const wtCid = wp.data?.data?.cid;
  check("WT ghim tai lieu -> 201", wp.status === 201 && /^b[a-z2-7]{58}$/.test(wtCid ?? ""), errOf(wp));
  const wg = await call("GET", `/ipfs/${wtCid}`);
  check("WT gateway 429, doc da ghim -> GET /ipfs/<cid> 200 dung noi dung", wg.status === 200 && canon(wg.data?.data) === canon(wtDoc), errOf(wg));
  check("WT ... va gateway dem = 0", (st.gwHits[wtCid] ?? 0) === 0, `dem=${st.gwHits[wtCid] ?? 0}`);
  const wh = await actor(); const whDoc = didDocOf(wh);
  const wp2 = await call("POST", "/ipfs/pin", { json: whDoc, name: "wt-did" }, wh.token);
  const wCid2 = wp2.data?.data?.cid;
  const ws = await call("POST", "/did/save", { did: wh.did, documentCid: wCid2, documentHash: sha3(whDoc), docJson: whDoc, txHash: "0x" + randomBytes(32).toString("hex") }, wh.token);
  check("WT pin -> /did/save -> 201", wp2.status === 201 && ws.status === 201, `${errOf(wp2)} | ${errOf(ws)}`);
  const wr = await call("GET", `/did/resolve?did=${encodeURIComponent(wh.did)}`);
  check("WT /did/resolve: document + integrityOk=true khi gateway 429", wr.status === 200 && canon(wr.data?.data?.document) === canon(whDoc) && wr.data.data.integrityOk === true, `${errOf(wr)} integrityOk=${wr.data?.data?.integrityOk}`);
  check("WT ... gateway khong bi goi cho CID cua DID", (st.gwHits[wCid2] ?? 0) === 0, `dem=${st.gwHits[wCid2] ?? 0}`);
  const cidF = fakeCid();
  const gF = await call("GET", `/ipfs/${cidF}`);
  check("WT giu ca cu: CID khong co trong bang -> van goi gateway (429 -> 502)", gF.status === 502 && msg(gF) === "Không đọc được nội dung từ IPFS, thử lại sau" && st.gwHits[cidF] === 1, errOf(gF));
  st.gwMode = "ok"; st.noGwStore = false;

  // --- DID ghi luc con mock van doc duoc sau khi chuyen pinata ---
  console.log("\n-- DID ghi o che do mock van doc duoc");
  const holder = await actor(); const doc = didDocOf(holder); const cidDid = fakeCid(); putObject(cidDid, doc);
  const save = await call("POST", "/did/save", { did: holder.did, documentCid: cidDid, documentHash: sha3(doc), docJson: doc, txHash: "0x" + randomBytes(32).toString("hex") }, holder.token);
  check("Luu DID (CID nam trong ipfs_objects) -> 201", save.status === 201, errOf(save));
  const rs = await call("GET", `/did/resolve?did=${encodeURIComponent(holder.did)}`);
  check("/did/resolve: co document va integrityOk=true", rs.status === 200 && canon(rs.data?.data?.document) === canon(doc) && rs.data.data.integrityOk === true, errOf(rs));
  const lk = await call("GET", `/lookup?q=${encodeURIComponent(cidDid)}`);
  check("/lookup theo CID cua DID: tra noi dung (private=false)", lk.status === 200 && lk.data?.data?.result?.private === false && canon(lk.data.data.result.content) === canon(doc), errOf(lk));
  const lk2 = await call("GET", `/lookup?q=${encodeURIComponent(holder.did)}`);
  check("/lookup theo DID: document + integrityOk", lk2.status === 200 && lk2.data?.data?.result?.integrityOk === true && canon(lk2.data.data.result.document) === canon(doc), errOf(lk2));
  check("... va khong lan nao goi gateway cho CID cua DID", (st.gwHits[cidDid] ?? 0) === 0, `dem=${st.gwHits[cidDid] ?? 0}`);
} catch (e) {
  check("kich ban chay het khong ngoai le", false, String(e?.stack ?? e).split("\n").slice(0, 3).join(" | "));
} finally {
  srv.close();
}
const bad = rows.filter((r) => !r.ok).length;
console.log(`\nPinata gia: ${rows.length - bad}/${rows.length} dat`);
process.exit(bad ? 1 : 0);
