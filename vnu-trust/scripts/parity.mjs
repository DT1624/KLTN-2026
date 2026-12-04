// Kiểm tra HAI BACKEND TƯƠNG ĐƯƠNG NHAU.
//
// Hai cài đặt (TypeScript cổng 4000, Go cổng 4001) phải trả về cùng mã trạng
// thái và cùng hình dạng dữ liệu cho cùng một yêu cầu. Đây là thứ ràng buộc
// chúng không lệch nhau khi code tiến hoá — thiếu nó thì việc "cùng hợp đồng
// API" chỉ là lời hứa trong tài liệu.
//
//   node scripts/parity.mjs
import { ed25519 } from "@noble/curves/ed25519";
import { sha3_256 } from "@noble/hashes/sha3";
import { gunzipSync } from "node:zlib";
import { execFileSync } from "node:child_process";
// Goi v2: dung lo hop le (Merkle, chu ky that, phong bi, credentialStatus). Bo nay luon chay qua
// node_noble (chep thanh frontend/.tmp-parity.mjs) nen duong dan tuong doi la tu frontend/.
import { buildBatch, batchBody, freeIndices, plainVp, sha3 as sha3v, canonical } from "../backend/scripts/lib-v2.mjs";
import { fakeShareBlob } from "../backend/scripts/lib-envelope.mjs";
import { seedRole } from "../backend/scripts/lib-seed.mjs";
import { guardBases } from "../backend/scripts/lib-guard.mjs";
guardBases(["TS_BASE", "GO_BASE"]);

const TS = process.env.TS_BASE ?? "http://localhost:4000/api";
const GO = process.env.GO_BASE ?? "http://localhost:4001/api";

const hex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const rows = [];

// P3: phong bì ĐÚNG CẤU TRÚC (byte ngẫu nhiên) — backend chỉ kiểm cấu trúc, không giải mã.
const b64r = (n) => { const a = new Uint8Array(n); crypto.getRandomValues(a); return btoa(String.fromCharCode(...a)); };
const envelopeFor = (vcIdHash, holderAddr, issuerAddr) => ({
  v: 1, alg: "A256GCM", aad: `vnu-vc:${vcIdHash}`, iv: b64r(12), ct: b64r(96),
  recipients: [{ kid: holderAddr, role: "holder", epk: b64r(32), iv: b64r(12), wk: b64r(48) },
               { kid: issuerAddr, role: "issuer", epk: b64r(32), iv: b64r(12), wk: b64r(48) }],
});

async function call(base, method, path, body, token) {
  const r = await fetch(base + path, {
    method,
    headers: {
      ...(body ? { "content-type": "application/json" } : {}),
      ...(token ? { authorization: "Bearer " + token } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text.slice(0, 200); }
  return { status: r.status, data, cc: r.headers.get("cache-control") ?? "" };
}

function shapeMerged(arr, depth) {
  if (arr.every((x) => x && typeof x === "object" && !Array.isArray(x))) {
    const keys = new Map();
    for (const x of arr) for (const [k, val] of Object.entries(x)) {
      const sh = shape(val, depth + 1);
      const cur = keys.get(k) ?? new Set();
      if (sh !== "null") cur.add(sh);
      keys.set(k, cur);
    }
    return "{" + [...keys.keys()].sort().map((k) => `${k}:${keys.get(k).size ? [...keys.get(k)].sort().join("|") : "null"}`).join(",") + "}";
  }
  return shape(arr[0], depth);
}

/** Hình dạng dữ liệu: tập khoá đã sắp xếp, đệ quy — bỏ qua giá trị cụ thể. */
function shape(v, depth = 0) {
  if (depth > 3) return "…";
  if (v === null) return "null";
  // Mảng: gộp hình dạng của MỌI phần tử (hợp khoá; null chỉ tính khi mọi phần tử đều null). Trước đây chỉ xét
  // v[0], nên các văn bằng cùng issued_at (thứ tự phụ vc_id ngẫu nhiên theo từng bên) làm kết quả chập chờn
  // tuỳ phần tử đầu là bản ghi đã thu hồi hay chưa. Đây là sửa test, không đổi đặc tả.
  if (Array.isArray(v)) return v.length ? `[${shapeMerged(v, depth + 1)}]` : "[]";
  if (typeof v === "object") {
    return "{" + Object.keys(v).sort().map((k) => `${k}:${shape(v[k], depth + 1)}`).join(",") + "}";
  }
  return typeof v;
}

function compare(name, a, b, { compareShape = true } = {}) {
  const sameStatus = a.status === b.status;
  const sameShape = !compareShape || shape(a.data?.data) === shape(b.data?.data);
  const ok = sameStatus && sameShape;
  rows.push({ name, ok });
  const detail = !sameStatus
    ? `mã khác nhau: TS=${a.status} GO=${b.status}`
    : !sameShape
      ? `hình dạng khác nhau:\n      TS: ${shape(a.data?.data)}\n      GO: ${shape(b.data?.data)}`
      : `cả hai ${a.status}${a.status >= 400 && typeof a.data?.error === "string" ? " — " + a.data.error.slice(0, 90) : ""}`;
  console.log(`${ok ? "  KHỚP" : "  LỆCH"}  ${name}  → ${detail}`);
  return ok;
}

/** Tạo một tài khoản trên MỘT backend rồi đăng nhập ở CẢ HAI — chứng minh
 *  chúng dùng chung CSDL và chung cách xác thực. */
async function makeActor(role, label) {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const address = hex(sha3_256(new Uint8Array([...pub, 0x00])));
  const did = `did:vnu:${address}`;

  // DESIGN_ROLE_UNIFY S1: đăng ký luôn là holder (không gửi role). Offline: vai trò admin/issuer gieo vào CSDL KIỂM THU
  // (seedRole từ chối vnu_trust) trước khi đăng nhập; online vai trò đến từ chuỗi nên không gieo.
  const reg = await call(TS, "POST", "/entities/register", {
    address, publicKeyHex: hex(pub), did, label,
  });
  if (reg.status !== 201) throw new Error(`đăng ký lỗi: ${JSON.stringify(reg.data)}`);
  if (role !== "holder" && (await call(TS, "GET", "/health")).data?.data?.verifyOnChain === false) seedRole(address, role);

  const login = async (base) => {
    const ch = await call(base, "POST", "/auth/challenge", { address });
    if (ch.status !== 200) throw new Error(`challenge lỗi tại ${base}: ${JSON.stringify(ch.data)}`);
    const sig = hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), priv));
    const vf = await call(base, "POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature: sig });
    if (vf.status !== 200) throw new Error(`verify lỗi tại ${base}: ${JSON.stringify(vf.data)}`);
    return vf.data.data.token;
  };

  return {
    address, did, priv, pub, tokenTS: await login(TS), tokenGO: await login(GO),
    sign: (m) => hex(ed25519.sign(new TextEncoder().encode(m), priv)),
  };
}

console.log("\n=== A. Tuyến công khai ===");
compare("GET /health", await call(TS, "GET", "/health"), await call(GO, "GET", "/health"),
  { compareShape: false });
compare("GET /stats", await call(TS, "GET", "/stats"), await call(GO, "GET", "/stats"));
compare("GET /lookup — định danh không hợp lệ",
  await call(TS, "GET", "/lookup?q=khong-hop-le"), await call(GO, "GET", "/lookup?q=khong-hop-le"));
compare("GET /lookup — thiếu tham số",
  await call(TS, "GET", "/lookup"), await call(GO, "GET", "/lookup"));
compare("GET /did/resolve — DID không tồn tại",
  await call(TS, "GET", "/did/resolve?did=did:vnu:holder:0x" + "9".repeat(64)),
  await call(GO, "GET", "/did/resolve?did=did:vnu:holder:0x" + "9".repeat(64)));

console.log("\n=== B. Kiểm tra dữ liệu vào ===");
const badInputs = [
  ["địa chỉ ví sai định dạng", "POST", "/entities/register",
    { address: "sai", publicKeyHex: "0x" + "a".repeat(64), did: "did:vnu:0x1", label: "X" }],
  // Đặc tả đổi (DESIGN_ROLE_UNIFY S1): không còn trường role; "tự đăng ký root" / "vai trò không tồn tại" nay đều là
  // trường lạ (400), nên chỉ còn giữ một ca "gửi role" ở mục M; ở đây giữ phép đối chiếu hai bên cùng 400.
  ["tự khai role root (trường lạ)", "POST", "/entities/register",
    { address: "0x" + "1".repeat(64), publicKeyHex: "0x" + "a".repeat(64),
      did: "did:vnu:0x" + "1".repeat(64), role: "root", label: "X" }],
  ["DID không bám theo địa chỉ ví", "POST", "/entities/register",
    { address: "0x" + "3".repeat(64), publicKeyHex: "0x" + "a".repeat(64),
      did: "did:vnu:0x" + "4".repeat(64), label: "X" }],
  ["tên hiển thị quá ngắn", "POST", "/entities/register",
    { address: "0x" + "5".repeat(64), publicKeyHex: "0x" + "a".repeat(64),
      did: "did:vnu:0x" + "5".repeat(64), label: "X" }],
  ["challenge cho địa chỉ chưa đăng ký", "POST", "/auth/challenge", { address: "0x" + "7".repeat(64) }],
  ["chữ ký sai độ dài", "POST", "/auth/verify",
    { address: "0x" + "8".repeat(64), nonce: "abcdefgh", signature: "0xdeadbeef" }],
];
for (const [name, method, path, body] of badInputs) {
  compare(name, await call(TS, method, path, body), await call(GO, method, path, body));
}

console.log("\n=== C. Kiểm soát truy cập ===");
const authCases = [
  // Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D3): /holder/credentials đã bỏ; phép 401 chuyển sang /holder/shares.
  ["không có token", "GET", "/holder/shares", null, null],
  ["token rác", "GET", "/holder/shares", null, "khong-phai-jwt"],
  ["tuyến admin, không token", "GET", "/admin/overview", null, null],
  ["tuyến issuer, không token", "GET", "/issuer/stats", null, null],
];
for (const [name, method, path, body, tok] of authCases) {
  compare(name, await call(TS, method, path, body, tok), await call(GO, method, path, body, tok));
}

console.log("\n=== D. Phiên dùng chéo được giữa hai backend ===");
const holder = await makeActor("holder", "Nguoi so huu doi chieu");
rows.push({ name: "Tạo tài khoản ở TS rồi đăng nhập được ở cả hai", ok: !!(holder.tokenTS && holder.tokenGO) });
console.log(`  ${holder.tokenTS && holder.tokenGO ? "KHỚP" : "LỆCH"}  Tạo tài khoản ở TS rồi đăng nhập được ở cả hai`);

compare("GET /auth/me (mỗi bên dùng token của mình)",
  await call(TS, "GET", "/auth/me", null, holder.tokenTS),
  await call(GO, "GET", "/auth/me", null, holder.tokenGO));

// Token do TS cấp phải dùng được ở Go và ngược lại, vì chung JWT_SECRET.
const crossA = await call(GO, "GET", "/holder/shares", null, holder.tokenTS);
const crossB = await call(TS, "GET", "/holder/shares", null, holder.tokenGO);
const crossOK = crossA.status === 200 && crossB.status === 200;
rows.push({ name: "Token cấp bởi backend này dùng được ở backend kia", ok: crossOK });
console.log(`  ${crossOK ? "KHỚP" : "LỆCH"}  Token cấp bởi backend này dùng được ở backend kia  → TS→GO ${crossA.status}, GO→TS ${crossB.status}${crossA.status === 401 && crossB.status === 401 ? " (JWT_SECRET hai backend khác nhau?)" : ""}`);

// GĐ4 (D3): ba tuyến holder đọc theo tài khoản đã bỏ ở CẢ HAI backend => cùng 404 "Không có tuyến".
for (const p of ["/holder/credentials", "/holder/credentials/urn:uuid:x", "/holder/credentials/urn:uuid:x/envelope"]) {
  const a = await call(TS, "GET", p, null, holder.tokenTS), g = await call(GO, "GET", p, null, holder.tokenGO);
  const okR = a.status === 404 && g.status === 404 && /Không có tuyến/.test(JSON.stringify(a.data)) && /Không có tuyến/.test(JSON.stringify(g.data));
  rows.push({ name: `GET ${p} đã bỏ → 404 "Không có tuyến" ở cả hai`, ok: okR });
  console.log(`  ${okR ? "KHỚP" : "LỆCH"}  GET ${p} đã bỏ → 404 ở cả hai  → TS ${a.status}, GO ${g.status}`);
}
compare("GET /holder/shares",
  await call(TS, "GET", "/holder/shares", null, holder.tokenTS),
  await call(GO, "GET", "/holder/shares", null, holder.tokenGO));
compare("GET /issuer/stats với vai trò holder → 403",
  await call(TS, "GET", "/issuer/stats", null, holder.tokenTS),
  await call(GO, "GET", "/issuer/stats", null, holder.tokenGO));

console.log("\n=== E. Không tin dữ liệu client ===");
const fakeTx = "0x" + "ab".repeat(32);
const doc = { "@context": ["https://www.w3.org/ns/did/v1"], id: holder.did };
const pinTS = await call(TS, "POST", "/ipfs/pin", { json: doc, name: "doi-chieu" }, holder.tokenTS);
const pinGO = await call(GO, "POST", "/ipfs/pin", { json: doc, name: "doi-chieu" }, holder.tokenGO);
compare("POST /ipfs/pin", pinTS, pinGO);

// Chế độ mock sinh CID tất định từ nội dung -> hai backend phải cho CÙNG một CID.
const sameCID = pinTS.data?.data?.cid === pinGO.data?.data?.cid;
rows.push({ name: "CID chế độ mock giống nhau ở hai backend", ok: sameCID });
console.log(`  ${sameCID ? "KHỚP" : "LỆCH"}  CID chế độ mock giống nhau ở hai backend  → TS=${pinTS.data?.data?.cid?.slice(0,20)}… GO=${pinGO.data?.data?.cid?.slice(0,20)}…`);

// Mỗi actor phải ghim ĐÚNG tài liệu của chính mình rồi khai hash của chính tài
// liệu đó. Dùng chung một CID cho hai tài liệu khác nhau thì integrityOk luôn
// false — và bài kiểm sẽ "đạt" vì một lý do chẳng liên quan gì tới điều nó định
// chứng minh.
async function mkSaveBody(a, base, token) {
  const docA = { "@context": ["https://www.w3.org/ns/did/v1"], id: a.did };
  const pin = await call(base, "POST", "/ipfs/pin", { json: docA, name: "doi-chieu" }, token);
  return {
    did: a.did,
    documentCid: pin.data?.data?.cid ?? "bafkrei" + "a".repeat(52),
    documentHash: hex(sha3_256(new TextEncoder().encode(JSON.stringify(docA)))),
    docJson: docA,
    txHash: fakeTx,
  };
}

// Hai backend dùng CHUNG một CSDL, nên không thể ghi cùng một DID ở cả hai rồi
// đòi kết quả giống nhau — bên sau sẽ đụng ràng buộc UNIQUE. Mỗi bên phải có
// một tài khoản riêng thì phép đối chiếu mới nói lên điều gì.
const saverTS = await makeActor("holder", "Nguoi ghi DID phia TS");
const saverGO = await makeActor("holder", "Nguoi ghi DID phia GO");
const bodyTS = await mkSaveBody(saverTS, TS, saverTS.tokenTS);
const bodyGO = await mkSaveBody(saverGO, GO, saverGO.tokenGO);
compare("POST /did/save với txHash bịa (kết quả tuỳ VERIFY_ONCHAIN)",
  await call(TS, "POST", "/did/save", bodyTS, saverTS.tokenTS),
  await call(GO, "POST", "/did/save", bodyGO, saverGO.tokenGO));
compare("POST /did/save với CID rỗng → bị từ chối",
  await call(TS, "POST", "/did/save", { ...bodyTS, documentCid: "" }, saverTS.tokenTS),
  await call(GO, "POST", "/did/save", { ...bodyGO, documentCid: "" }, saverGO.tokenGO));

// Nội dung ghim qua backend NÀY phải đọc được ở backend KIA. Trước đây kho mock
// nằm trong bộ nhớ từng tiến trình, nên nội dung ghim qua TS thì Go không thấy
// (và mất sạch sau mỗi lần khởi động lại) — hệ quả là mọi DID cũ resolve ra
// integrityOk: null, tức "không kiểm được toàn vẹn" cho đúng thứ hệ thống sinh
// ra để bảo đảm. Nay kho mock nằm trong CSDL dùng chung.
const didTS = await call(TS, "GET", `/did/resolve?did=${encodeURIComponent(saverTS.did)}`);
const didGO = await call(GO, "GET", `/did/resolve?did=${encodeURIComponent(saverTS.did)}`);
compare("GET /did/resolve — DID ghim ở TS, đọc ở cả hai", didTS, didGO);
const crossIntegrity =
  didTS.data?.data?.integrityOk === true && didGO.data?.data?.integrityOk === true;
rows.push({ name: "Toàn vẹn tài liệu DID kiểm được ở CẢ HAI backend", ok: crossIntegrity });
console.log(`  ${crossIntegrity ? "KHỚP" : "LỆCH"}  Toàn vẹn tài liệu DID kiểm được ở CẢ HAI backend` +
  `  → TS integrityOk=${didTS.data?.data?.integrityOk}, GO integrityOk=${didGO.data?.data?.integrityOk}`);

console.log("\n=== F. Quản trị quyền hạn trên chuỗi ===");
// Tuyến mới thêm cùng lúc ở hai backend. Không đối chiếu là cách chắc chắn
// nhất để chúng lệch nhau ngay từ ngày đầu.
const authorityGuards = [
  ["GET /admin/authority/root — không token", "GET", "/admin/authority/root", null, null],
  ["GET /admin/authority/root — vai trò holder → 403", "GET", "/admin/authority/root", null, "HOLDER"],
  ["GET /admin/authority/role/{addr} — vai trò holder → 403",
    "GET", "/admin/authority/role/0x" + "1".repeat(64), null, "HOLDER"],
  ["POST /admin/authority/admins — vai trò holder → 403", "POST", "/admin/authority/admins",
    { address: "0x" + "1".repeat(64), txHash: fakeTx }, "HOLDER"],
  ["POST /admin/authority/issuers — vai trò holder → 403", "POST", "/admin/authority/issuers",
    { address: "0x" + "1".repeat(64), vcTypeMask: 1, expiresAt: 0, txHash: fakeTx }, "HOLDER"],
  ["POST /admin/authority/root/propose — vai trò holder → 403", "POST", "/admin/authority/root/propose",
    { address: "0x" + "1".repeat(64), txHash: fakeTx }, "HOLDER"],
  // Tuyến nhận quyền root CỐ Ý không chặn theo vai trò: người được đề cử lúc
  // đó chưa phải root. Nó phải thất bại ở bước xác minh giao dịch, không phải 403.
  ["POST /authority/root/accept — không token", "POST", "/authority/root/accept",
    { txHash: fakeTx }, null],
  ["GET /authority/root — holder đọc được (không chặn vai trò)", "GET", "/authority/root", null, "HOLDER"],
];
for (const [name, method, path, body, who] of authorityGuards) {
  const tsTok = who === "HOLDER" ? holder.tokenTS : who;
  const goTok = who === "HOLDER" ? holder.tokenGO : who;
  compare(name, await call(TS, method, path, body, tsTok), await call(GO, method, path, body, goTok));
}

// Dữ liệu vào sai phải bị TỪ CHỐI GIỐNG NHAU ở cả hai, kể cả khi người gọi
// đúng vai trò — đây là chỗ hai bản cài đặt hay lệch thứ tự kiểm tra nhất.
const adminActor = await makeActor("admin", "Quan tri vien doi chieu");
const authorityInputs = [
  ["địa chỉ sai định dạng khi cấp admin", "POST", "/admin/authority/admins",
    { address: "khong-phai-dia-chi", txHash: fakeTx }],
  ["txHash sai định dạng khi cấp admin", "POST", "/admin/authority/admins",
    { address: "0x" + "1".repeat(64), txHash: "0xngan" }],
  ["vcTypeMask ngoài khoảng cho phép", "POST", "/admin/authority/issuers",
    { address: "0x" + "1".repeat(64), vcTypeMask: 999, expiresAt: 0, txHash: fakeTx }],
  ["vcTypeMask bằng 0", "POST", "/admin/authority/issuers",
    { address: "0x" + "1".repeat(64), vcTypeMask: 0, expiresAt: 0, txHash: fakeTx }],
  ["hạn uỷ quyền đã ở quá khứ", "POST", "/admin/authority/issuers",
    { address: "0x" + "1".repeat(64), vcTypeMask: 1, expiresAt: 1000, txHash: fakeTx }],
  ["trạng thái issuer không hợp lệ", "POST", `/admin/authority/issuers/0x${"1".repeat(64)}/status`,
    { status: "khong-ton-tai", reason: "thu nghiem", txHash: fakeTx }],
  ["lý do quá ngắn khi đổi trạng thái issuer", "POST", `/admin/authority/issuers/0x${"1".repeat(64)}/status`,
    { status: "revoked", reason: "x", txHash: fakeTx }],
  // Hai phép dưới dừng ở rào "chỉ root" (403) chứ chưa chạm tới phần kiểm tra
  // địa chỉ — điều cần đối chiếu là CẢ HAI dừng ở cùng một chỗ, cùng một mã.
  ["admin (không phải root) không đề cử được root — chính mình", "POST", "/admin/authority/root/propose",
    { address: adminActor.address, txHash: fakeTx }],
  ["admin (không phải root) không đề cử được root — địa chỉ lạ", "POST", "/admin/authority/root/propose",
    { address: "0x" + "c".repeat(64), txHash: fakeTx }],
];
for (const [name, method, path, body] of authorityInputs) {
  compare(name, await call(TS, method, path, body, adminActor.tokenTS),
    await call(GO, method, path, body, adminActor.tokenGO));
}

// 92.8: tuyen gia han don vi cap (authority::renew_issuer). Doi chieu ma VA thong diep loi (cung thu tu kiem o hai ben):
// hinh dang 400 -> actor -> han <= now 400 -> xac minh giao dich. Than strict {expiresAt:int, txHash}.
{
  const nowS = Math.floor(Date.now() / 1000);
  const tg = adminActor.address;
  const delegator = await makeActor("issuer", "Issuer gia han doi chieu"); // che khuat delegator khai bao sau (TDZ)
  const errOf = (r) => (typeof r.data === "object" ? r.data?.error : r.data) ?? "";
  const rnCases = [
    ["gia han: expiresAt dạng chuỗi → 400", { expiresAt: String(nowS + 99999), txHash: fakeTx }, 400],
    ["gia han: expiresAt số lẻ → 400", { expiresAt: nowS + 99999.5, txHash: fakeTx }, 400],
    ["gia han: expiresAt = 0 → 400", { expiresAt: 0, txHash: fakeTx }, 400],
    ["gia han: trường lạ → 400", { expiresAt: nowS + 99999, txHash: fakeTx, reason: "la" }, 400],
    ["gia han: thiếu txHash → 400", { expiresAt: nowS + 99999 }, 400],
    ["gia han: txHash sai dạng → 400", { expiresAt: nowS + 99999, txHash: "0xngan" }, 400],
    ["gia han: hạn ở quá khứ → 400", { expiresAt: nowS - 3600, txHash: fakeTx }, 400],
  ];
  for (const [path, label] of [[`/admin/authority/issuers/${tg}/renew`, "admin"], [`/issuer/sub-issuers/${tg}/renew`, "sub"]]) {
    const w = label === "admin" ? adminActor : delegator;
    for (const [name, body] of rnCases) {
      // tuyen sub: offline 403 dung TRUOC han <= now (han qua khu o offline la 403, khong phai 400) -- chi doi chieu ma + thong diep.
      const a = await call(TS, "POST", path, body, w.tokenTS), b = await call(GO, "POST", path, body, w.tokenGO);
      compare(`${label} ${name}`, a, b);
      // Thong diep chi doi chieu o cac loi NGHIEP VU (han qua khu, 403 sub offline): loi hinh dang do zod/encoding-json sinh ra,
      // khac loi van tu o MOI tuyen khac cua hai backend (chi doi chieu ma + hinh dang), nen khong ep o day.
      if (!/hạn ở quá khứ/.test(name)) continue;
      const same = errOf(a) === errOf(b);
      rows.push({ name: `${label} ${name} — cùng thông điệp lỗi`, ok: same });
      if (!same) console.log(`  LỆCH  ${label} ${name} — thông điệp:\n      TS: ${errOf(a)}\n      GO: ${errOf(b)}`);
    }
  }
  compare("gia han (admin): holder → 403", await call(TS, "POST", `/admin/authority/issuers/${tg}/renew`, { expiresAt: nowS + 99999, txHash: fakeTx }, holder.tokenTS),
    await call(GO, "POST", `/admin/authority/issuers/${tg}/renew`, { expiresAt: nowS + 99999, txHash: fakeTx }, holder.tokenGO));
  compare("gia han (sub): holder → 403", await call(TS, "POST", `/issuer/sub-issuers/${tg}/renew`, { expiresAt: nowS + 99999, txHash: fakeTx }, holder.tokenTS),
    await call(GO, "POST", `/issuer/sub-issuers/${tg}/renew`, { expiresAt: nowS + 99999, txHash: fakeTx }, holder.tokenGO));
  compare("gia han (admin): không token → 401", await call(TS, "POST", `/admin/authority/issuers/${tg}/renew`, { expiresAt: nowS + 99999, txHash: fakeTx }, null),
    await call(GO, "POST", `/admin/authority/issuers/${tg}/renew`, { expiresAt: nowS + 99999, txHash: fakeTx }, null));
  // hop le ve hinh thuc, offline: admin -> qua xac minh (offline bo qua) -> 200; sub -> 403 (khong xac dinh duoc cha)
  const okB = { expiresAt: nowS + 99999, txHash: fakeTx };
  const [a1, b1] = [await call(TS, "POST", `/admin/authority/issuers/${tg}/renew`, okB, adminActor.tokenTS), await call(GO, "POST", `/admin/authority/issuers/${tg}/renew`, okB, adminActor.tokenGO)];
  compare("gia han (admin): hợp lệ về hình thức, offline", a1, b1);
  const [a2, b2] = [await call(TS, "POST", `/issuer/sub-issuers/${tg}/renew`, okB, delegator.tokenTS), await call(GO, "POST", `/issuer/sub-issuers/${tg}/renew`, okB, delegator.tokenGO)];
  compare("gia han (sub): hợp lệ về hình thức, offline → 403", a2, b2);
}

// Ảnh chụp quyền của một địa chỉ có thật phải cùng hình dạng ở hai bên.
compare("GET /admin/authority/role/{addr} — địa chỉ có thật",
  await call(TS, "GET", `/admin/authority/role/${adminActor.address}`, null, adminActor.tokenTS),
  await call(GO, "GET", `/admin/authority/role/${adminActor.address}`, null, adminActor.tokenGO));
compare("GET /admin/authority/root — admin đọc được",
  await call(TS, "GET", "/admin/authority/root", null, adminActor.tokenTS),
  await call(GO, "GET", "/admin/authority/root", null, adminActor.tokenGO));

console.log("\n=== G. Trường lạ trong thân yêu cầu ===");
// Lệch THẬT từng bắt được ở đây: zod mặc định BỎ QUA trường lạ còn encoding/json
// bên Go (DisallowUnknownFields) thì TỪ CHỐI — cùng một yêu cầu, TS trả 201 còn
// Go trả 400. Hai bên nay đều nghiêm ngặt. Gõ nhầm `expireAt` thay vì
// `expiresAt` phải báo lỗi ngay, chứ không lặng lẽ cấp văn bằng vĩnh viễn.
const unknownFieldCases = [
  ["đăng ký thực thể kèm trường lạ", "POST", "/entities/register",
    { address: "0x" + "d".repeat(64), publicKeyHex: "0x" + "a".repeat(64),
      did: "did:vnu:0x" + "d".repeat(64),
      label: "Kiem thu truong la", truongLa: "gia tri thua" }, null],
  ["xin challenge kèm trường lạ", "POST", "/auth/challenge",
    { address: "0x" + "d".repeat(64), themGiDo: 1 }, null],
  ["tạo bản trình bày kèm trường lạ", "POST", "/holder/presentations",
    { vpId: "urn:uuid:khong-quan-trong",
      blob: fakeShareBlob(), vpHash: "0x" + "b".repeat(64),
      proofValue: "0x" + "c".repeat(128), vpJson: { thua: true } }, "HOLDER"],
  // Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D4): vcIds bị bỏ khỏi thân => nay là trường lạ.
  ["tạo bản trình bày còn gửi vcIds (đã bỏ) → 400", "POST", "/holder/presentations",
    { vpId: "urn:uuid:khong-quan-trong", vcIds: ["urn:uuid:x-khong-quan-trong"],
      blob: fakeShareBlob(), vpHash: "0x" + "b".repeat(64),
      proofValue: "0x" + "c".repeat(128) }, "HOLDER"],
  ["đổi trạng thái VC kèm trường lạ", "POST", "/issuer/credentials/khong-ton-tai/revoke",
    { reason: "thu nghiem", txHash: fakeTx, themTruong: "x" }, "HOLDER"],
];
for (const [name, method, path, body, who] of unknownFieldCases) {
  const tsTok = who === "HOLDER" ? holder.tokenTS : who;
  const goTok = who === "HOLDER" ? holder.tokenGO : who;
  compare(name, await call(TS, method, path, body, tsTok), await call(GO, method, path, body, goTok));
}

console.log("\n=== H. Liên kết chia sẻ ===");
compare("GET /verify/share/{token} không tồn tại",
  await call(TS, "GET", "/verify/share/khong-ton-tai-gi-ca"),
  await call(GO, "GET", "/verify/share/khong-ton-tai-gi-ca"));
compare("POST /verify/share/{token} không tồn tại",
  await call(TS, "POST", "/verify/share/khong-ton-tai-gi-ca", { vp: {} }),
  await call(GO, "POST", "/verify/share/khong-ton-tai-gi-ca", { vp: {} }));
// P3: trình duyệt người xác minh phải gửi bản trình bày đã giải mã.
compare("POST /verify/share/{token} thiếu vp → 400",
  await call(TS, "POST", "/verify/share/khong-ton-tai-gi-ca"),
  await call(GO, "POST", "/verify/share/khong-ton-tai-gi-ca"));
compare("POST /verify/share/{token} kèm trường lạ → 400",
  await call(TS, "POST", "/verify/share/khong-ton-tai-gi-ca", { vp: {}, thua: 1 }),
  await call(GO, "POST", "/verify/share/khong-ton-tai-gi-ca", { vp: {}, thua: 1 }));

console.log("\n=== I. Tra một văn bằng theo mã ===");
// Ba tuyến này từng CHỈ CÓ ở bản TypeScript: bản Go không đăng ký route nên
// cùng một yêu cầu cho 404-của-router thay vì 403/404-của-nghiệp-vụ. Giao diện
// quản trị cần chúng để đọc số hiệu on-chain của văn bằng trước khi ký giao
// dịch cưỡng chế, nên chỗ lệch này đã thành lỗi thật chứ không còn là lý thuyết.
const vcLookupCases = [
  ["GET /issuer/credentials/{vcId} — vai trò holder → 403", "/issuer/credentials/urn:uuid:khong-ton-tai", "HOLDER"],
  ["GET /admin/credentials/{vcId} — vai trò holder → 403", "/admin/credentials/urn:uuid:khong-ton-tai", "HOLDER"],
  ["GET /admin/credentials/{vcId} — admin, mã không tồn tại", "/admin/credentials/urn:uuid:khong-ton-tai", "ADMIN"],
  ["GET /admin/credentials/{vcId} — không token", "/admin/credentials/urn:uuid:khong-ton-tai", null],
];
for (const [name, path, who] of vcLookupCases) {
  const tsTok = who === "HOLDER" ? holder.tokenTS : who === "ADMIN" ? adminActor.tokenTS : who;
  const goTok = who === "HOLDER" ? holder.tokenGO : who === "ADMIN" ? adminActor.tokenGO : who;
  compare(name, await call(TS, "GET", path, null, tsTok), await call(GO, "GET", path, null, goTok));
}

console.log("\n=== J. Tra theo địa chỉ và số liệu biểu đồ ===");
// Hai tuyến by-address từng chỉ có ở bản TS: giao diện khôi phục ví và thẻ DID
// gãy ngay khi đổi sang Go.
const byAddrCases = [
  ["GET /entities/by-address — đã đăng ký", `/entities/by-address/${holder.address}`, null],
  ["GET /entities/by-address — chưa đăng ký", `/entities/by-address/0x${"6".repeat(64)}`, null],
  ["GET /did/by-address — chưa có DID", `/did/by-address/0x${"6".repeat(64)}`, null],
  ["GET /issuer/stats — vai trò holder → 403", "/issuer/stats", "HOLDER"],
  ["GET /admin/analytics — admin", "/admin/analytics", "ADMIN"],
  ["GET /admin/analytics — vai trò holder → 403", "/admin/analytics", "HOLDER"],
];
for (const [name, path, who] of byAddrCases) {
  const tsTok = who === "HOLDER" ? holder.tokenTS : who === "ADMIN" ? adminActor.tokenTS : who;
  const goTok = who === "HOLDER" ? holder.tokenGO : who === "ADMIN" ? adminActor.tokenGO : who;
  compare(name, await call(TS, "GET", path, null, tsTok), await call(GO, "GET", path, null, goTok));
}

// ---- Đợt rà soát bảo mật (docs/SECURITY_REVIEW.md): mỗi hành vi mới phải giống nhau ở hai bên.
async function callRaw(base, method, path, raw) {
  const r = await fetch(base + path, { method, headers: { "content-type": "application/json" }, body: raw });
  return { status: r.status, data: await r.json().catch(() => null) };
}
{
  // S-01: địa chỉ không khớp khoá công khai; địa chỉ chữ hoa được chuẩn hoá.
  const p1 = ed25519.getPublicKey(ed25519.utils.randomPrivateKey());
  const other = "0x" + "7".repeat(64);
  const bad = { address: other, publicKeyHex: hex(p1), did: `did:vnu:${other}`, label: "Mạo danh" };
  compare("S-01 đăng ký địa chỉ không khớp khoá công khai → 400",
    await call(TS, "POST", "/entities/register", bad), await call(GO, "POST", "/entities/register", bad));

  // S-03: tra CID của nội dung không phải DID Document → không trả nội dung.
  const pinBody = { json: { credentialSubject: { "vnu:studentId": "SV-PARITY" } }, name: "vc" };
  const cTS = (await call(TS, "POST", "/ipfs/pin", pinBody, holder.tokenTS)).data?.data?.cid;
  const lTS = await call(TS, "GET", `/lookup?q=${cTS}`), lGO = await call(GO, "GET", `/lookup?q=${cTS}`);
  compare("S-03 GET /lookup — CID văn bằng (riêng tư)", lTS, lGO);
  const noLeak = ![lTS, lGO].some((r) => JSON.stringify(r.data).includes("SV-PARITY"));
  rows.push({ name: "S-03 không bên nào lộ nội dung văn bằng qua /lookup", ok: noLeak });
  console.log(`  ${noLeak ? "KHỚP" : "LỆCH"}  S-03 không bên nào lộ nội dung văn bằng qua /lookup`);
  // P3: gateway công khai chỉ phát DID Document và bản mã, không phát lại JSON dạng rõ.
  compare("S-03b GET /ipfs/{cid} — JSON dạng rõ đã ghim → 404",
    await call(TS, "GET", `/ipfs/${cTS}`), await call(GO, "GET", `/ipfs/${cTS}`));
  const envCid = (await call(TS, "POST", "/ipfs/pin",
    { json: envelopeFor("0x" + "e".repeat(64), holder.address, "0x" + "1".repeat(64)), name: "vc" }, holder.tokenTS)).data?.data?.cid;
  compare("S-03b GET /ipfs/{cid} — phong bì mã hoá → 200",
    await call(TS, "GET", `/ipfs/${envCid}`), await call(GO, "GET", `/ipfs/${envCid}`));
  compare("S-03b GET /ipfs/{cid} — CID sai định dạng → 400",
    await call(TS, "GET", "/ipfs/khong-phai-cid"), await call(GO, "GET", "/ipfs/khong-phai-cid"));

  // P-05: hồ sơ công khai không có tên hiển thị.
  const eTS = await call(TS, "GET", `/entities/by-address/${holder.address}`);
  const eGO = await call(GO, "GET", `/entities/by-address/${holder.address}`);
  const noLabel = eTS.data?.data?.label === null && eGO.data?.data?.label === null;
  rows.push({ name: "P-05 /entities/by-address trả label = null ở cả hai bên", ok: noLabel });
  console.log(`  ${noLabel ? "KHỚP" : "LỆCH"}  P-05 /entities/by-address trả label = null ở cả hai bên`);

  // S-07, L-02, L-03: dung lượng ghim, thân hỏng, thân quá lớn, NUL.
  const big = { json: { x: "a".repeat(300 * 1024) }, name: "lon" };
  compare("S-07 POST /ipfs/pin 300KB → 413",
    await call(TS, "POST", "/ipfs/pin", big, holder.tokenTS), await call(GO, "POST", "/ipfs/pin", big, holder.tokenGO));
  compare("L-02 JSON hỏng → 400",
    await callRaw(TS, "POST", "/auth/challenge", "{hỏng"), await callRaw(GO, "POST", "/auth/challenge", "{hỏng"));
  const huge = JSON.stringify({ address: "0x" + "a".repeat(3 * 1024 * 1024) });
  compare("L-02 thân > 2MB → 413",
    await callRaw(TS, "POST", "/auth/challenge", huge), await callRaw(GO, "POST", "/auth/challenge", huge));
  const nul = JSON.stringify({ address: "0x1\u0000" });
  compare("L-03 chuỗi chứa NUL → 400",
    await callRaw(TS, "POST", "/auth/challenge", nul), await callRaw(GO, "POST", "/auth/challenge", nul));

  // L-05: lọc trạng thái và phân trang không hợp lệ.
  const iss = await makeActor("issuer", "Đơn vị đối chiếu");
  compare("L-05 GET /issuer/credentials?status=sai → 400",
    await call(TS, "GET", "/issuer/credentials?status=sai", null, iss.tokenTS),
    await call(GO, "GET", "/issuer/credentials?status=sai", null, iss.tokenGO));
  compare("L-05 GET /issuer/credentials?status=active",
    await call(TS, "GET", "/issuer/credentials?status=active", null, iss.tokenTS),
    await call(GO, "GET", "/issuer/credentials?status=active", null, iss.tokenGO));
  compare("L-05 GET /admin/audit?limit=100000 → 400",
    await call(TS, "GET", "/admin/audit?limit=100000", null, adminActor.tokenTS),
    await call(GO, "GET", "/admin/audit?limit=100000", null, adminActor.tokenGO));
  compare("L-05 GET /admin/issuers?offset=-1 → 400",
    await call(TS, "GET", "/admin/issuers?offset=-1", null, adminActor.tokenTS),
    await call(GO, "GET", "/admin/issuers?offset=-1", null, adminActor.tokenGO));
}

// Giao diện bật/tắt màn hình uỷ quyền theo cờ này, nên thiếu ở một bên là giao
// diện đổi hành vi chỉ vì người dùng chọn backend khác ở thanh trên.
const meTS = await call(TS, "GET", "/auth/me", null, holder.tokenTS);
const meGO = await call(GO, "GET", "/auth/me", null, holder.tokenGO);
const bothCanDelegate =
  typeof meTS.data?.data?.onChain?.canDelegate === "boolean" &&
  typeof meGO.data?.data?.onChain?.canDelegate === "boolean";
rows.push({ name: "/auth/me trả canDelegate ở cả hai backend", ok: bothCanDelegate });
console.log(`  ${bothCanDelegate ? "KHỚP" : "LỆCH"}  /auth/me trả canDelegate ở cả hai backend` +
  `  → TS=${meTS.data?.data?.onChain?.canDelegate}, GO=${meGO.data?.data?.onChain?.canDelegate}`);

console.log("\n=== K. Logic hợp đồng 13/11/2026: kiểm duyệt DID, uỷ quyền, tạm ngưng của admin ===");
// Tuyến mới thêm cùng lúc ở hai backend (bài học #22). Hợp đồng đòi admin và
// issuer có DID ACTIVE, nên actor ở đây phải ghi DID thật — admin không DID thì
// mọi tuyến kiểm quyền on-chain dừng ở 403 và phép đối chiếu chẳng chứng minh gì.
async function withDid(a) {
  const body = await mkSaveBody(a, TS, a.tokenTS);
  const r = await call(TS, "POST", "/did/save", body, a.tokenTS);
  if (r.status !== 201 && r.status !== 200) throw new Error(`ghi DID lỗi: ${JSON.stringify(r.data)}`);
  return a;
}
const live = (await call(TS, "GET", "/health")).data?.data?.verifyOnChain !== false;
const modAdmin = await withDid(await makeActor("admin", "Admin kiem duyet"));
const otherAdmin = await withDid(await makeActor("admin", "Admin khac"));
const issTS = await withDid(await makeActor("issuer", "Issuer phia TS"));
const issGO = await withDid(await makeActor("issuer", "Issuer phia GO"));
const tgtTS = await withDid(await makeActor("holder", "Dich kiem duyet TS"));
const tgtGO = await withDid(await makeActor("holder", "Dich kiem duyet GO"));

const didStatus = (st, reason = "Kiem duyet doi chieu") => ({ status: st, reason, txHash: fakeTx });
const pairs = [
  ["POST /admin/dids/{addr}/status — vai trò holder → 403",
    [TS, `/admin/dids/${tgtTS.address}/status`, didStatus("suspended"), holder.tokenTS],
    [GO, `/admin/dids/${tgtGO.address}/status`, didStatus("suspended"), holder.tokenGO]],
  ["POST /admin/dids/{addr}/status — trạng thái lạ → 400",
    [TS, `/admin/dids/${tgtTS.address}/status`, didStatus("xoa"), modAdmin.tokenTS],
    [GO, `/admin/dids/${tgtGO.address}/status`, didStatus("xoa"), modAdmin.tokenGO]],
  ["POST /admin/dids/{addr}/status — lý do quá ngắn → 400",
    [TS, `/admin/dids/${tgtTS.address}/status`, didStatus("suspended", "x"), modAdmin.tokenTS],
    [GO, `/admin/dids/${tgtGO.address}/status`, didStatus("suspended", "x"), modAdmin.tokenGO]],
  ["POST /admin/dids/{addr}/status — kèm trường lạ → 400",
    [TS, `/admin/dids/${tgtTS.address}/status`, { ...didStatus("suspended"), thua: 1 }, modAdmin.tokenTS],
    [GO, `/admin/dids/${tgtGO.address}/status`, { ...didStatus("suspended"), thua: 1 }, modAdmin.tokenGO]],
  ["POST /admin/dids/{addr}/status — admin khoá DID của holder",
    [TS, `/admin/dids/${tgtTS.address}/status`, didStatus("suspended"), modAdmin.tokenTS],
    [GO, `/admin/dids/${tgtGO.address}/status`, didStatus("suspended"), modAdmin.tokenGO]],
  ["POST /admin/dids/{addr}/status — admin thường khoá DID admin khác → 403 (offline) / chuỗi chặn",
    [TS, `/admin/dids/${otherAdmin.address}/status`, didStatus("suspended"), modAdmin.tokenTS],
    [GO, `/admin/dids/${otherAdmin.address}/status`, didStatus("suspended"), modAdmin.tokenGO]],
  ["POST /admin/dids/{addr}/status — thu hồi DID của issuer (M-01)",
    [TS, `/admin/dids/${issTS.address}/status`, didStatus("revoked"), modAdmin.tokenTS],
    [GO, `/admin/dids/${issGO.address}/status`, didStatus("revoked"), modAdmin.tokenGO]],
  ["POST /admin/credentials/{vcId}/suspend — vai trò holder → 403",
    [TS, "/admin/credentials/urn:uuid:khong-ton-tai/suspend", { reason: "thu nghiem", txHash: fakeTx }, holder.tokenTS],
    [GO, "/admin/credentials/urn:uuid:khong-ton-tai/suspend", { reason: "thu nghiem", txHash: fakeTx }, holder.tokenGO]],
  ["POST /admin/credentials/{vcId}/suspend — admin, mã không tồn tại",
    [TS, "/admin/credentials/urn:uuid:khong-ton-tai/suspend", { reason: "thu nghiem", txHash: fakeTx }, modAdmin.tokenTS],
    [GO, "/admin/credentials/urn:uuid:khong-ton-tai/suspend", { reason: "thu nghiem", txHash: fakeTx }, modAdmin.tokenGO]],
  ["POST /admin/authority/admins/{addr}/revoke — kèm trường status thừa → 400",
    [TS, `/admin/authority/admins/${otherAdmin.address}/revoke`, { reason: "thu nghiem", txHash: fakeTx, status: "revoked" }, modAdmin.tokenTS],
    [GO, `/admin/authority/admins/${otherAdmin.address}/revoke`, { reason: "thu nghiem", txHash: fakeTx, status: "revoked" }, modAdmin.tokenGO]],
];
for (const [name, [b1, p1, body1, t1], [b2, p2, body2, t2]] of pairs) {
  compare(name, await call(b1, "POST", p1, body1, t1), await call(b2, "POST", p2, body2, t2));
}


// Sau khi kiểm duyệt, chỉ mục ở hai bên phải phản ánh đúng điều hợp đồng làm.
if (!live) {
  const sTS = (await call(TS, "GET", `/did/by-address/${tgtTS.address}`)).data?.data?.status;
  const sGO = (await call(GO, "GET", `/did/by-address/${tgtGO.address}`)).data?.data?.status;
  const okSusp = sTS === "suspended" && sGO === "suspended";
  rows.push({ name: "DID bị admin khoá đọc ra 'suspended' ở cả hai", ok: okSusp });
  console.log(`  ${okSusp ? "KHỚP" : "LỆCH"}  DID bị admin khoá đọc ra 'suspended' ở cả hai  → TS=${sTS}, GO=${sGO}`);
  const rTS = (await call(TS, "GET", `/entities/by-address/${issTS.address}`)).data?.data?.role;
  const rGO = (await call(GO, "GET", `/entities/by-address/${issGO.address}`)).data?.data?.role;
  // 92.8: DAC TA DOI (92-spec D1, 03/12/2026): chuyen DID sang "revoked" CHI root; admin nhan 403 TRUOC moi thay doi => vai tro
  // issuer GIU NGUYEN o ca hai (truoc D1 phep nay doi "ha ve holder" -- tien de do da loi thoi, khong con la hanh vi dung).
  const okM01 = rTS === "issuer" && rGO === "issuer";
  rows.push({ name: "M-01/D1: admin (khong phai root) thu hồi DID issuer bị 403 nên vai trò issuer GIỮ NGUYÊN ở cả hai", ok: okM01 });
  console.log(`  ${okM01 ? "KHỚP" : "LỆCH"}  M-01/D1: admin thu hồi DID issuer bị 403 nên vai trò issuer giữ nguyên ở cả hai  → TS=${rTS}, GO=${rGO}`);
}

// Uỷ quyền: quan hệ cha–con chỉ tồn tại trên chuỗi, nên chế độ offline từ chối
// thẳng thay vì đoán (cùng tinh thần canDelegateOffline).
const delegator = await withDid(await makeActor("issuer", "Issuer uy quyen"));
const delegCases = [
  ["GET /issuer/delegation — issuer", "GET", "/issuer/delegation", null, delegator],
  ["GET /issuer/delegation — vai trò holder → 403", "GET", "/issuer/delegation", null, holder],
  ["POST /issuer/sub-issuers — bit uỷ quyền → 400", "POST", "/issuer/sub-issuers",
    { address: tgtTS.address, vcTypeMask: 33, expiresAt: 0, txHash: fakeTx }, delegator],
  ["POST /issuer/sub-issuers — kèm trường lạ → 400", "POST", "/issuer/sub-issuers",
    { address: tgtTS.address, vcTypeMask: 1, expiresAt: 0, txHash: fakeTx, thua: 1 }, delegator],
  ["POST /issuer/sub-issuers — hợp lệ về hình thức", "POST", "/issuer/sub-issuers",
    { address: tgtTS.address, vcTypeMask: 1, expiresAt: 0, txHash: fakeTx }, delegator],
  ["POST /issuer/sub-issuers/{addr}/status — kích hoạt lại không được phép → 400", "POST",
    `/issuer/sub-issuers/${tgtTS.address}/status`, { status: "active", reason: "thu nghiem", txHash: fakeTx }, delegator],
  ["POST /issuer/sub-issuers/{addr}/status — tạm ngưng", "POST",
    `/issuer/sub-issuers/${tgtTS.address}/status`, { status: "suspended", reason: "thu nghiem", txHash: fakeTx }, delegator],
];
for (const [name, method, path, body, a] of delegCases) {
  compare(name, await call(TS, method, path, body, a.tokenTS), await call(GO, method, path, body, a.tokenGO));
}

// vc_type phải là đúng MỘT bit: hợp đồng từ chối "cử nhân + thạc sĩ" (3).
const vcIss = await withDid(await makeActor("issuer", "Issuer kiem loai van bang"));
// Goi v2: than cap lo HOP LE moi cho thay duoc rao vc_type (schema), khong phai thieu truong.
const mbBatch = (base, tok) => buildBatch(base, { ...vcIss, token: vcIss[tok] }, holder, [3], { vcType: 3 });
const multiBitTS = batchBody(mbBatch(TS, "tokenTS"), fakeTx), multiBitGO = batchBody(mbBatch(GO, "tokenGO"), fakeTx);
compare("POST /issuer/credentials — vcType nhiều bit → 400",
  await call(TS, "POST", "/issuer/credentials", multiBitTS, vcIss.tokenTS),
  await call(GO, "POST", "/issuer/credentials", multiBitGO, vcIss.tokenGO));

console.log("\n=== L. Goi v2 (25/11/2026): cap lo Merkle, kiem kho, cap lai, doi trang thai don/lo, /free, /status, effective, xem xet theo lo, chuyen vi, tu khoa DID ===");
// Che do offline di duoc HET luong (khong xac minh giao dich), nen o day ghi that roi so ca GIA TRI o nhung
// cho quyet dinh, khong chi ma trang thai. Moi ben mot bo actor va van bang rieng -- hai backend dung chung
// CSDL (bai hoc #7); chi so trang thai la cua tung issuer nen hai issuer khac nhau khong dung nhau.
const canon = canonical;
const sha3hex = (str) => hex(sha3_256(new TextEncoder().encode(str)));
const valueCheck = (name, ok, detail) => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "KHỚP" : "LỆCH"}  ${name}  → ${detail}`);
};
async function both(name, method, pTS, bTS, tTS, pGO, bGO, tGO) {
  const a = await call(TS, method, pTS, bTS, tTS);
  const b = await call(GO, method, pGO, bGO, tGO);
  compare(name, a, b);
  return [a, b];
}
// /status tra THANG tai lieu (khong boc phong bi): boc lai de compare() so hinh dang cua chinh tai lieu.
const wrapDoc = (r) => ({ status: r.status, data: { data: r.data } });
// Bit i cua danh sach da giai nen: byte i/8, mat na 0x80 >> (i%8).
const bitsOf = (doc) => {
  const enc = doc?.credentialSubject?.encodedList;
  if (typeof enc !== "string" || enc[0] !== "u") return null;
  return gunzipSync(Buffer.from(enc.slice(1), "base64url"));
};
const bitAt = (bits, i) => bits !== null && (bits[i >> 3] & (0x80 >> (i & 7))) !== 0;

// --- 92.2 (D1, dac ta 03/12/2026): CHI root duoc chuyen DID sang "revoked" (vinh vien); suspended/active van cho admin.
// Thu tu: hinh dang (400) -> quyen root (403) -> ... Dieu nay chi thay duoc o che do offline (live: lenh chain quyet dinh).
// Compare() o tren chi so hai ben VOI NHAU; phep duoi day dat ky vong tuyet doi (ca hai deu hong khi ma san pham chua doi).
if (!live) {
  const q92 = (sql) => execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
    "-d", process.env.DB_NAME ?? "vnu_trust_test", "-v", "ON_ERROR_STOP=1", "-Atc", sql], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
  if ((process.env.DB_NAME ?? "vnu_trust_test") === "vnu_trust") throw new Error("tu choi doi CSDL dev");
  const didSt = (addr) => q92(`SELECT string_agg(d.status::text, ',') FROM did_documents d JOIN entities e ON e.id = d.entity_id WHERE e.address = '${addr}'`);
  const rootDid = await withDid(await makeActor("root", "Root doi chieu DID"));
  const revoke = (base, tok, who) => call(base, "POST", `/admin/dids/${who.address}/status`, didStatus("revoked"), tok);
  const mm = (r) => JSON.stringify(r.data);
  // admin thuong thu hoi DID -> 403 (khong 200), thong diep noi ro root; DID khong doi.
  const [dT, dG] = [await revoke(TS, modAdmin.tokenTS, issTS), await revoke(GO, modAdmin.tokenGO, issGO)];
  valueCheck("D1 DID: admin thường chuyển DID sang revoked → 403 \"root\" ở cả hai (TS và Go cùng mã)",
    [dT, dG].every((r) => r.status === 403 && /root/i.test(mm(r))), `TS=${dT.status} ${mm(dT).slice(0, 80)} GO=${dG.status} ${mm(dG).slice(0, 80)}`);
  valueCheck("D1 DID: sau lần admin bị 403, DID của issuer vẫn active (không hàng nào đổi) ở cả hai",
    didSt(issTS.address) === "active" && didSt(issGO.address) === "active", `TS=${didSt(issTS.address)} GO=${didSt(issGO.address)}`);
  // 403 đứng TRƯỚC xác minh giao dịch và trước tra DID: DID không tồn tại + txHash vô nghĩa vẫn 403 (không 404/400-giao-dịch).
  const ghost = "0x" + "7".repeat(64);
  const [gT, gG] = [await call(TS, "POST", `/admin/dids/${ghost}/status`, didStatus("revoked"), modAdmin.tokenTS), await call(GO, "POST", `/admin/dids/${ghost}/status`, didStatus("revoked"), modAdmin.tokenGO)];
  valueCheck("D1 DID: admin thường + địa chỉ lạ + txHash vô nghĩa → 403 (rào root đứng trước mọi kiểm khác) ở cả hai", [gT, gG].every((r) => r.status === 403), `TS=${gT.status} GO=${gG.status}`);
  // hinh dang dung truoc: trang thai la -> 400 ke ca khi nguoi goi khong phai root.
  const [sT, sG] = [await call(TS, "POST", `/admin/dids/${ghost}/status`, didStatus("xoa"), modAdmin.tokenTS), await call(GO, "POST", `/admin/dids/${ghost}/status`, didStatus("xoa"), modAdmin.tokenGO)];
  valueCheck("D1 DID: trạng thái lạ với admin thường → 400 (hình dạng đứng TRƯỚC rào root) ở cả hai", [sT, sG].every((r) => r.status === 400), `TS=${sT.status} GO=${sG.status}`);
  // suspended / active van cho admin thuong.
  const [aT, aG] = [await call(TS, "POST", `/admin/dids/${tgtTS.address}/status`, didStatus("suspended"), modAdmin.tokenTS), await call(GO, "POST", `/admin/dids/${tgtGO.address}/status`, didStatus("suspended"), modAdmin.tokenGO)];
  valueCheck("D1 DID: admin thường vẫn khoá (suspended) DID được → 200 ở cả hai", [aT, aG].every((r) => r.status === 200), `TS=${aT.status} GO=${aG.status}`);
  const [bT, bG] = [await call(TS, "POST", `/admin/dids/${tgtTS.address}/status`, didStatus("active"), modAdmin.tokenTS), await call(GO, "POST", `/admin/dids/${tgtGO.address}/status`, didStatus("active"), modAdmin.tokenGO)];
  valueCheck("D1 DID: admin thường vẫn mở (active) DID được → 200 ở cả hai", [bT, bG].every((r) => r.status === 200), `TS=${bT.status} GO=${bG.status}`);
  // root thu hoi duoc.
  const [rT, rG] = [await revoke(TS, rootDid.tokenTS, issTS), await revoke(GO, rootDid.tokenGO, issGO)];
  valueCheck("D1 DID: root chuyển DID sang revoked → 200 ở cả hai", [rT, rG].every((r) => r.status === 200), `TS=${rT.status} ${mm(rT).slice(0, 80)} GO=${rG.status} ${mm(rG).slice(0, 80)}`);
  valueCheck("D1 DID: sau khi root thu hồi, did_documents của issuer = revoked ở cả hai", didSt(issTS.address) === "revoked" && didSt(issGO.address) === "revoked", `TS=${didSt(issTS.address)} GO=${didSt(issGO.address)}`);
}

if (!live) {
  const enc = encodeURIComponent;
  // Moi ben: mot issuer, hai holder (vi cu, vi moi). Lo 4 van bang dau tien cho holder cu.
  const side = async (tag) => {
    const base = tag === "TS" ? TS : GO, tok = tag === "TS" ? "tokenTS" : "tokenGO";
    const iss = await withDid(await makeActor("issuer", `Issuer L ${tag}`));
    const h1 = await withDid(await makeActor("holder", `Holder cu L ${tag}`));
    const h2 = await withDid(await makeActor("holder", `Holder moi L ${tag}`));
    const call_ = (m, p, b, t) => call(base, m, p, b, t);
    const who = { ...iss, token: iss[tok] };
    const freeR = await call_("GET", "/issuer/status-list/free?count=4", null, who.token);
    const idx = freeR.data?.data?.indices;
    const b = buildBatch(base, who, h1, idx, { fields: { "vnu:degreeName": "Cu nhan doi chieu" } });
    return { tag, base, tok, iss, h1, h2, who, b, call_, freeR };
  };
  const T = await side("TS");
  const G = await side("GO");
  const A = modAdmin;

  // --- /free ---
  compare("GET /issuer/status-list/free?count=4", T.freeR, G.freeR);
  await both("GET /issuer/status-list/free?count=0 → 400", "GET", "/issuer/status-list/free?count=0", null, T.iss.tokenTS,
    "/issuer/status-list/free?count=0", null, G.iss.tokenGO);
  await both("GET /issuer/status-list/free?count=257 → 400", "GET", "/issuer/status-list/free?count=257", null, T.iss.tokenTS,
    "/issuer/status-list/free?count=257", null, G.iss.tokenGO);
  await both("GET /issuer/status-list/free?count=0x10 → 400 (không coerce)", "GET", "/issuer/status-list/free?count=0x10", null, T.iss.tokenTS,
    "/issuer/status-list/free?count=0x10", null, G.iss.tokenGO);
  await both("GET /issuer/status-list/free?thua=1 → 400", "GET", "/issuer/status-list/free?thua=1", null, T.iss.tokenTS,
    "/issuer/status-list/free?thua=1", null, G.iss.tokenGO);
  await both("GET /issuer/status-list/free — vai trò holder → 403", "GET", "/issuer/status-list/free", null, holder.tokenTS,
    "/issuer/status-list/free", null, holder.tokenGO);

  // --- Kiem kho (H-1) cap lo: hop le → 200, hong → cung ma, KHONG ghi gi ---
  const bodyOf = (S, mut) => batchBody(S.b, undefined, mut);
  const noTx = (S, mut) => { const x = bodyOf(S, mut); delete x.txHash; return x; };
  const [ck1] = await both("POST /issuer/credentials/check — lô hợp lệ → 200", "POST", "/issuer/credentials/check", noTx(T), T.iss.tokenTS,
    "/issuer/credentials/check", noTx(G), G.iss.tokenGO);
  valueCheck("Kiểm khô lô hợp lệ trả {ok:true} ở cả hai", ck1.data?.data?.ok === true, JSON.stringify(ck1.data?.data));
  // Dac ta doi o GD5 (DESIGN_HOLDER_CUSTODY E1): loi tung muc khong con la 400 ma gom thanh 200 {ok:false, problems}.
  const [ckM1, ckM2] = await both("POST /issuer/credentials/check — bằng chứng Merkle sai → 200 {ok:false, problems} (E1)", "POST", "/issuer/credentials/check",
    noTx(T, (x) => { x.items[0].merkleProof = [hex(new Uint8Array(32).fill(7))]; }), T.iss.tokenTS,
    "/issuer/credentials/check", noTx(G, (x) => { x.items[0].merkleProof = [hex(new Uint8Array(32).fill(7))]; }), G.iss.tokenGO);
  valueCheck("E1: Merkle sai -> status 200, ok:false, problems[0] {index:0, message Merkle} ở cả hai, cùng thông điệp (sau khi bỏ vcId/gốc riêng từng bên)",
    [ckM1, ckM2].every((r) => r.status === 200 && r.data?.data?.ok === false && r.data.data.problems?.[0]?.index === 0 && /Merkle/.test(r.data.data.problems[0].message ?? ""))
      && (ckM1.data?.data?.problems?.[0]?.message ?? "").replace(/\(.*?\)|0x[0-9a-f]{64}/g, "#") === (ckM2.data?.data?.problems?.[0]?.message ?? "").replace(/\(.*?\)|0x[0-9a-f]{64}/g, "#"),
    `TS=${ckM1.status} ${JSON.stringify(ckM1.data?.data ?? ckM1.data)?.slice(0, 160)} | GO=${ckM2.status} ${JSON.stringify(ckM2.data?.data ?? ckM2.data)?.slice(0, 160)}`);
  await both("POST /issuer/credentials/check — kèm txHash (trường lạ) → 400", "POST", "/issuer/credentials/check",
    bodyOf(T), T.iss.tokenTS, "/issuer/credentials/check", bodyOf(G), G.iss.tokenGO);
  await both("POST /issuer/credentials/check — vcType là chuỗi → 400 (không coerce)", "POST", "/issuer/credentials/check",
    noTx(T, (x) => { x.vcType = "1"; }), T.iss.tokenTS, "/issuer/credentials/check", noTx(G, (x) => { x.vcType = "1"; }), G.iss.tokenGO);
  // Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D2): phép M-1 (DID người nhận khớp ví) bỏ khỏi máy chủ; thay bằng kiểm cấu trúc.
  await both("POST /issuer/credentials/check — thân cũ còn holderDid (trường lạ) → 400", "POST", "/issuer/credentials/check",
    noTx(T, (x) => { x.items[0].holderDid = T.h2.did; }), T.iss.tokenTS,
    "/issuer/credentials/check", noTx(G, (x) => { x.items[0].holderDid = G.h2.did; }), G.iss.tokenGO);
  await both("POST /issuer/credentials/check — thân cũ còn holderAddress (trường lạ) → 400", "POST", "/issuer/credentials/check",
    noTx(T, (x) => { x.items[0].holderAddress = T.h2.address; }), T.iss.tokenTS,
    "/issuer/credentials/check", noTx(G, (x) => { x.items[0].holderAddress = G.h2.address; }), G.iss.tokenGO);
  await both("POST /issuer/credentials/check — thiếu inboxTag → 400", "POST", "/issuer/credentials/check",
    noTx(T, (x) => { delete x.items[0].inboxTag; }), T.iss.tokenTS,
    "/issuer/credentials/check", noTx(G, (x) => { delete x.items[0].inboxTag; }), G.iss.tokenGO);
  await both("POST /issuer/credentials/check — thiếu ackHash → 400", "POST", "/issuer/credentials/check",
    noTx(T, (x) => { delete x.items[0].ackHash; }), T.iss.tokenTS,
    "/issuer/credentials/check", noTx(G, (x) => { delete x.items[0].ackHash; }), G.iss.tokenGO);
  const [e1tagT, e1tagG] = await both("POST /issuer/credentials/check — inboxTag khác kid mục holder → 200 {ok:false} (E1: lỗi phong bì gom vào problems)", "POST", "/issuer/credentials/check",
    noTx(T, (x) => { x.items[0].inboxTag = x.items[1].inboxTag; }), T.iss.tokenTS,
    "/issuer/credentials/check", noTx(G, (x) => { x.items[0].inboxTag = x.items[1].inboxTag; }), G.iss.tokenGO);
  valueCheck("E1: inboxTag khác kid mục holder -> status 200, ok:false, problems có mục index 0 ở cả hai (không còn 400)",
    [e1tagT, e1tagG].every((r) => r.status === 200 && r.data?.data?.ok === false && r.data.data.problems?.some((p) => p.index === 0)),
    `TS=${e1tagT.status} ${JSON.stringify(e1tagT.data?.data ?? e1tagT.data)?.slice(0, 120)} | GO=${e1tagG.status}`);
  // GIU 400 (E1 chi gom loi MUC, con loi HINH DANG than van 400): inboxTag la dia chi vi sai dinh dang `0x + 32 hex` ngay o schema.
  await both("POST /issuer/credentials/check — kid mục holder là địa chỉ ví (kiểu cũ) → 400 (sai hình dạng inboxTag, không gom vào problems)", "POST", "/issuer/credentials/check",
    noTx(T, (x) => { x.items[0].envelope.recipients[0].kid = T.h1.address; x.items[0].inboxTag = T.h1.address; }), T.iss.tokenTS,
    "/issuer/credentials/check", noTx(G, (x) => { x.items[0].envelope.recipients[0].kid = G.h1.address; x.items[0].inboxTag = G.h1.address; }), G.iss.tokenGO);
  await both("POST /issuer/credentials/check — vai trò holder → 403", "POST", "/issuer/credentials/check", noTx(T), holder.tokenTS,
    "/issuer/credentials/check", noTx(G), holder.tokenGO);
  // GĐ4: "ví holder rỗng" kiểm qua hộp thư công khai — thẻ của lô vừa kiểm khô chưa được ghi.
  // Đặc tả đổi 03/12/2026 (A1, .run/agent/89-spec.md S1): GET /inbox/{tag} bỏ; "chưa có phong bì" nay là status not_found của open-batch.
  const ob = (S, items) => ({ items: items.map((i) => ({ tag: S.b.seals[i].inboxTag, ackSecret: S.b.seals[i].ackSecret })) });
  const afterCheckT = await call(TS, "POST", "/inbox/open-batch", ob(T, [0])), afterCheckG = await call(GO, "POST", "/inbox/open-batch", ob(G, [0]));
  valueCheck("Kiểm khô không ghi gì: hộp thư chưa có phong bì của lô (open-batch → not_found ở cả hai)",
    [afterCheckT, afterCheckG].every((r) => r.status === 200 && r.data?.data?.items?.[0]?.status === "not_found"), `TS ${afterCheckT.status} ${afterCheckT.data?.data?.items?.[0]?.status} GO ${afterCheckG.status} ${afterCheckG.data?.data?.items?.[0]?.status}`);

  // --- Cap lo that ---
  for (const [name, mk] of [
    ["kèm trường lạ trong item → 400", (S) => bodyOf(S, (x) => { x.items[0].ipfsCid = "bafkrei" + "a".repeat(52); })],
    ["chỉ số không tăng (trùng) → 400", (S) => bodyOf(S, (x) => { x.items[1].statusIndex = x.items[0].statusIndex; })],
    ["lá không thuộc cây → 400", (S) => bodyOf(S, (x) => { x.items[2].contentHash = hex(new Uint8Array(32).fill(9)); })],
    ["thiếu phong bì → 400", (S) => bodyOf(S, (x) => { delete x.items[0].envelope; })],
  ]) {
    await both(`POST /issuer/credentials — ${name}`, "POST", "/issuer/credentials", mk(T), T.iss.tokenTS,
      "/issuer/credentials", mk(G), G.iss.tokenGO);
  }
  const [isT, isG] = await both("POST /issuer/credentials — cấp lô 4 văn bằng → 201", "POST", "/issuer/credentials", bodyOf(T), T.iss.tokenTS,
    "/issuer/credentials", bodyOf(G), G.iss.tokenGO);
  valueCheck("Cấp lô: root + count + vcIds đúng thứ tự ở cả hai",
    [[T, isT], [G, isG]].every(([S, r]) => r.data?.data?.root === S.b.root && r.data?.data?.count === 4 && JSON.stringify(r.data?.data?.vcIds) === JSON.stringify(S.b.vcIds)),
    `TS=${isT.data?.data?.count} GO=${isG.data?.data?.count}`);
  await both("POST /issuer/credentials — cấp lại đúng lô đã cấp → 409", "POST", "/issuer/credentials", bodyOf(T), T.iss.tokenTS,
    "/issuer/credentials", bodyOf(G), G.iss.tokenGO);

  // --- Doc: phong bi, danh sach, effective ---
  const vcT = T.b.vcIds, vcG = G.b.vcIds;
  // Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D3): tuyến holder đọc phong bì theo tài khoản bỏ; hộp thư công khai theo thẻ.
  // Đặc tả đổi 03/12/2026 (A1, S1): thay GET /inbox/{tag} bằng POST /inbox/open-batch (khoá bằng ackSecret).
  const [ibT, ibG] = await both("POST /inbox/open-batch — thẻ đúng + ackSecret đúng (không đăng nhập)", "POST", "/inbox/open-batch", ob(T, [0]), null,
    "/inbox/open-batch", ob(G, [0]), null);
  valueCheck("open-batch: status ok, envelope + meta đúng vcId/issuer/gốc Merkle, không có holder ở cả hai",
    [[ibT, T], [ibG, G]].every(([r, S]) => { const it = r.data?.data?.items?.[0]; return it?.status === "ok" && it.tag === S.b.seals[0].inboxTag && it.meta?.vcId === S.b.vcIds[0] && it.meta.issuerAddress === S.iss.address
      && it.meta.merkleRoot === S.b.root && Object.keys(it.meta).length === 12 && it.envelope?.recipients?.find((x) => x.role === "holder")?.kid === S.b.seals[0].inboxTag
      && !JSON.stringify(r.data).includes(S.h1.address) && !JSON.stringify(r.data).includes(S.h1.did); }),
    `TS=${JSON.stringify(ibT.data?.data?.items?.[0]?.meta)?.slice(0, 80)}`);
  const zeroSecret = hex(new Uint8Array(32));
  const [obMixT, obMixG] = await both("POST /inbox/open-batch — lô trộn [ok, thẻ lạ, sai bí mật, ok] → 200", "POST", "/inbox/open-batch",
    { items: [ob(T, [2]).items[0], { tag: `0x${"0".repeat(32)}`, ackSecret: zeroSecret }, { tag: T.b.seals[0].inboxTag, ackSecret: zeroSecret }, ob(T, [3]).items[0]] }, null,
    "/inbox/open-batch", { items: [ob(G, [2]).items[0], { tag: `0x${"0".repeat(32)}`, ackSecret: zeroSecret }, { tag: G.b.seals[0].inboxTag, ackSecret: zeroSecret }, ob(G, [3]).items[0]] }, null);
  valueCheck("open-batch trộn: status [ok, not_found, forbidden, ok] đúng thứ tự gửi; forbidden/not_found không lộ envelope/meta ở cả hai",
    [obMixT, obMixG].every((r) => { const its = r.data?.data?.items ?? []; return its.map((x) => x.status).join() === "ok,not_found,forbidden,ok" && ![1, 2].some((i) => "envelope" in its[i] || "meta" in its[i]); }),
    `TS=${(obMixT.data?.data?.items ?? []).map((x) => x.status)} GO=${(obMixG.data?.data?.items ?? []).map((x) => x.status)}`);
  const tagK = (i) => "0x" + i.toString(16).padStart(32, "0");
  for (const [name, mk] of [
    ["items rỗng → 400", () => ({ items: [] })],
    ["51 phần tử → 400", () => ({ items: Array.from({ length: 51 }, (_, i) => ({ tag: tagK(i + 1), ackSecret: zeroSecret })) })],
    ["trường lạ ở thân → 400", (S) => ({ ...ob(S, [0]), thua: 1 })],
    ["thiếu items → 400", () => ({})],
    ["phần tử thiếu ackSecret → 400", (S) => ({ items: [{ tag: S.b.seals[0].inboxTag }] })],
    ["phần tử có trường lạ (keep) → 400", (S) => ({ items: [{ ...ob(S, [0]).items[0], keep: true }] })],
    ["tag là địa chỉ ví → 400", (S) => ({ items: [{ tag: S.h1.address, ackSecret: zeroSecret }] })],
    ["ackSecret sai định dạng → 400", (S) => ({ items: [{ tag: S.b.seals[0].inboxTag, ackSecret: "khong-phai-hex" }] })],
    ["tag trùng trong cùng yêu cầu → 400", (S) => ({ items: [ob(S, [0]).items[0], ob(S, [0]).items[0]] })],
  ]) {
    const [rT, rG] = await both(`POST /inbox/open-batch — ${name}`, "POST", "/inbox/open-batch", mk(T), null, "/inbox/open-batch", mk(G), null);
    valueCheck(`open-batch ${name.split(" → ")[0]}: 400 thật (không phải "Không có tuyến") ở cả hai`, [rT, rG].every((r) => r.status === 400 && !/Không có tuyến/.test(JSON.stringify(r.data))), `TS=${rT.status} GO=${rG.status}`);
  }
  const [oldGetT, oldGetG] = await both("GET /inbox/{tag} (tuyến cũ đã bỏ) → 404 như tuyến không tồn tại", "GET", `/inbox/${T.b.seals[0].inboxTag}`, null, null, `/inbox/${G.b.seals[0].inboxTag}`, null, null);
  valueCheck("GET /inbox/{tag}: 404 'Không có tuyến' và không lộ meta ở cả hai", [oldGetT, oldGetG].every((r) => r.status === 404 && /Không có tuyến/.test(JSON.stringify(r.data)) && !/contentHash/.test(JSON.stringify(r.data))), `TS=${oldGetT.status} GO=${oldGetG.status}`);
  await both("GET /inbox/{tag} (tuyến cũ) — địa chỉ ví → 404 (không còn 400 theo định dạng thẻ)", "GET", `/inbox/${T.h1.address}`, null, null, `/inbox/${G.h1.address}`, null, null);
  // scan: duyệt hết các trang (CSDL kiểm thử dùng chung, có thể > 500 hàng), lọc theo thẻ của mình.
  const scanAll = async (base) => {
    let after = 0; const out = [];
    for (let i = 0; i < 200; i++) {
      const r = await call(base, "GET", `/inbox/scan?after=${after}&limit=500`);
      if (r.status !== 200) return { status: r.status, items: out, first: r };
      const items = r.data?.data?.items ?? []; out.push(...items);
      if (items.length === 0 || r.data?.data?.next == null) break;
      after = r.data.data.next;
    }
    return { status: 200, items: out };
  };
  const [scT, scG] = [await scanAll(TS), await scanAll(GO)];
  const mineOf = (sc, S) => sc.items.filter((x) => S.b.seals.some((z) => z.inboxTag === x.tag));
  valueCheck("/inbox/scan (duyệt trang): thấy đủ 4 thẻ của lô, mỗi mục đúng khoá {seq, epk, tag}, seq tăng dần, ở cả hai",
    [[scT, T], [scG, G]].every(([sc, S]) => mineOf(sc, S).length === 4
      && mineOf(sc, S).every((x) => Object.keys(x).sort().join() === "epk,seq,tag")
      && sc.items.every((x, i) => i === 0 || x.seq > sc.items[i - 1].seq)),
    `TS=${mineOf(scT, T).length}/${scT.items.length} GO=${mineOf(scG, G).length}/${scG.items.length}`);
  compare("GET /inbox/scan?after=0&limit=1 — hình dạng", await call(TS, "GET", "/inbox/scan?after=0&limit=1"), await call(GO, "GET", "/inbox/scan?after=0&limit=1"));
  compare("GET /inbox/scan?after=abc → 400", await call(TS, "GET", "/inbox/scan?after=abc"), await call(GO, "GET", "/inbox/scan?after=abc"));
  compare("GET /inbox/scan?limit=501 → 400", await call(TS, "GET", "/inbox/scan?limit=501"), await call(GO, "GET", "/inbox/scan?limit=501"));
  // ack: sai bí mật 403, đúng 200 (gọi lại được), thẻ lạ 404, thân hỏng 400.
  const ackBoth = async (name, tagT, tagG, bT, bG) => (await both(name, "POST", `/inbox/${tagT}/ack`, bT, null, `/inbox/${tagG}/ack`, bG, null));
  const [a403T, a403G] = await ackBoth("POST /inbox/{tag}/ack — sai bí mật → 403", T.b.seals[1].inboxTag, G.b.seals[1].inboxTag,
    { ackSecret: hex(new Uint8Array(32).fill(5)), keep: false }, { ackSecret: hex(new Uint8Array(32).fill(5)), keep: false });
  valueCheck("ack sai bí mật: 403 + thông điệp 'Bí mật xác nhận không đúng' ở cả hai", [a403T, a403G].every((r) => r.status === 403 && /Bí mật xác nhận không đúng/.test(JSON.stringify(r.data))),
    `TS=${JSON.stringify(a403T.data)?.slice(0, 80)} GO=${JSON.stringify(a403G.data)?.slice(0, 80)}`);
  await ackBoth("POST /inbox/{tag}/ack — đúng bí mật → 200", T.b.seals[1].inboxTag, G.b.seals[1].inboxTag,
    { ackSecret: T.b.seals[1].ackSecret, keep: false }, { ackSecret: G.b.seals[1].ackSecret, keep: false });
  await ackBoth("POST /inbox/{tag}/ack — gọi lại (idempotent), keep=true → 200", T.b.seals[1].inboxTag, G.b.seals[1].inboxTag,
    { ackSecret: T.b.seals[1].ackSecret, keep: true }, { ackSecret: G.b.seals[1].ackSecret, keep: true });
  await ackBoth("POST /inbox/{tag}/ack — thẻ không tồn tại → 404", `0x${"0".repeat(32)}`, `0x${"0".repeat(32)}`,
    { ackSecret: hex(new Uint8Array(32).fill(5)), keep: false }, { ackSecret: hex(new Uint8Array(32).fill(5)), keep: false });
  await ackBoth("POST /inbox/{tag}/ack — ackSecret sai định dạng → 400", T.b.seals[1].inboxTag, G.b.seals[1].inboxTag,
    { ackSecret: "khong-phai-hex", keep: false }, { ackSecret: "khong-phai-hex", keep: false });
  await ackBoth("POST /inbox/{tag}/ack — kèm trường lạ → 400", T.b.seals[1].inboxTag, G.b.seals[1].inboxTag,
    { ackSecret: T.b.seals[1].ackSecret, keep: false, thua: 1 }, { ackSecret: G.b.seals[1].ackSecret, keep: false, thua: 1 });
  // S1 ack-batch: ngữ nghĩa từng phần tử = ack đơn; thứ tự kiểm định dạng như open-batch.
  const ab = (S, i, keep = false, secret = S.b.seals[i].ackSecret, tag = S.b.seals[i].inboxTag) => ({ tag, ackSecret: secret, keep });
  const [abT, abG] = await both("POST /inbox/ack-batch — lô trộn [ok, thẻ lạ, sai bí mật, ok] → 200", "POST", "/inbox/ack-batch",
    { items: [ab(T, 2), ab(T, 0, false, zeroSecret, `0x${"0".repeat(32)}`), ab(T, 0, false, zeroSecret), ab(T, 3, true)] }, null,
    "/inbox/ack-batch", { items: [ab(G, 2), ab(G, 0, false, zeroSecret, `0x${"0".repeat(32)}`), ab(G, 0, false, zeroSecret), ab(G, 3, true)] }, null);
  valueCheck("ack-batch trộn: status [ok, not_found, forbidden, ok] đúng thứ tự gửi ở cả hai",
    [abT, abG].every((r) => (r.data?.data?.items ?? []).map((x) => x.status).join() === "ok,not_found,forbidden,ok"),
    `TS=${(abT.data?.data?.items ?? []).map((x) => x.status)} GO=${(abG.data?.data?.items ?? []).map((x) => x.status)} ${abT.status}/${abG.status}`);
  for (const [name, mk] of [
    ["items rỗng", () => ({ items: [] })],
    ["51 phần tử", () => ({ items: Array.from({ length: 51 }, (_, i) => ({ tag: tagK(i + 1), ackSecret: zeroSecret, keep: false })) })],
    ["thiếu keep", (S) => ({ items: [{ tag: S.b.seals[1].inboxTag, ackSecret: S.b.seals[1].ackSecret }] })],
    ["keep không phải boolean", (S) => ({ items: [ab(S, 1, "true")] })],
    ["phần tử có trường lạ", (S) => ({ items: [{ ...ab(S, 1), thua: 1 }] })],
    ["trường lạ ở thân", (S) => ({ items: [ab(S, 1)], thua: 1 })],
    ["tag trùng", (S) => ({ items: [ab(S, 1), ab(S, 1, true)] })],
    ["ackSecret sai định dạng", (S) => ({ items: [ab(S, 1, false, "khong-phai-hex")] })],
  ]) {
    const [rT, rG] = await both(`POST /inbox/ack-batch — ${name} → 400`, "POST", "/inbox/ack-batch", mk(T), null, "/inbox/ack-batch", mk(G), null);
    valueCheck(`ack-batch ${name}: 400 thật (không phải "Không có tuyến") ở cả hai`, [rT, rG].every((r) => r.status === 400 && !/Không có tuyến/.test(JSON.stringify(r.data))), `TS=${rT.status} GO=${rG.status}`);
  }
  await both("GET /issuer/credentials/{vcId}/envelope — issuer đúng", "GET", `/issuer/credentials/${enc(vcT[0])}/envelope`, null, T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[0])}/envelope`, null, G.iss.tokenGO);
  await both("GET /issuer/credentials/{vcId}/envelope — issuer khác → 404", "GET", `/issuer/credentials/${enc(vcT[0])}/envelope`, null, G.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[0])}/envelope`, null, T.iss.tokenGO);
  const [lT, lG] = await both("GET /issuer/credentials (kèm effective)", "GET", "/issuer/credentials", null, T.iss.tokenTS,
    "/issuer/credentials", null, G.iss.tokenGO);
  const effOf = (r) => JSON.stringify((r.data?.data ?? []).map((x) => [x.status, x.effective?.status, x.effective?.source, x.effective?.drift]));
  const effT = effOf(lT), effG = effOf(lG);
  valueCheck("effective: 4 văn bằng active/db-index/không lệch, cùng giá trị ở cả hai", effT === effG && (lT.data?.data ?? []).length === 4 &&
    lT.data.data.every((x) => x.effective?.status === "active" && x.effective?.drift === false), `TS=${effT.slice(0, 90)}`);
  await both("GET /issuer/credentials/{vcId}", "GET", `/issuer/credentials/${enc(vcT[1])}`, null, T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[1])}`, null, G.iss.tokenGO);

  // --- Doi trang thai DON (status_list::revoke/suspend/reinstate) ---
  const reason = (extra = {}) => ({ reason: "Doi chieu trang thai", txHash: fakeTx, ...extra });
  await both("POST /issuer/credentials/{vcId}/suspend → 200", "POST", `/issuer/credentials/${enc(vcT[1])}/suspend`, reason(), T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[1])}/suspend`, reason(), G.iss.tokenGO);
  await both("POST /issuer/credentials/{vcId}/suspend — đã ngưng → 409", "POST", `/issuer/credentials/${enc(vcT[1])}/suspend`, reason(), T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[1])}/suspend`, reason(), G.iss.tokenGO);
  await both("POST /issuer/credentials/{vcId}/suspend — lý do > 64 byte → 400", "POST", `/issuer/credentials/${enc(vcT[2])}/suspend`, reason({ reason: "x".repeat(65) }), T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[2])}/suspend`, reason({ reason: "x".repeat(65) }), G.iss.tokenGO);
  await both("POST /admin/credentials/{vcId}/reinstate — admin → 200", "POST", `/admin/credentials/${enc(vcT[1])}/reinstate`, reason(), A.tokenTS,
    `/admin/credentials/${enc(vcG[1])}/reinstate`, reason(), A.tokenGO);
  await both("POST /admin/credentials/{vcId}/reinstate — chưa ngưng → 409", "POST", `/admin/credentials/${enc(vcT[1])}/reinstate`, reason(), A.tokenTS,
    `/admin/credentials/${enc(vcG[1])}/reinstate`, reason(), A.tokenGO);
  await both("POST /issuer/credentials/{vcId}/revoke — VC[3] → 200", "POST", `/issuer/credentials/${enc(vcT[3])}/revoke`, reason(), T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[3])}/revoke`, reason(), G.iss.tokenGO);
  await both("POST /issuer/credentials/{vcId}/revoke — đã thu hồi → 409", "POST", `/issuer/credentials/${enc(vcT[3])}/revoke`, reason(), T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[3])}/revoke`, reason(), G.iss.tokenGO);

  // --- Xem xet theo LO (C2) ---
  const batch = (S, ids, extra = {}) => ({ action: "revoke", vcIds: ids, reason: "Xem xet sau thu hoi", txHash: fakeTx, ...extra });
  await both("GET /admin/issuers/{addr}/credentials — admin (kèm effective)",
    "GET", `/admin/issuers/${T.iss.address}/credentials`, null, A.tokenTS,
    `/admin/issuers/${G.iss.address}/credentials`, null, A.tokenGO);
  await both("GET /admin/issuers/{addr}/credentials — vai trò holder → 403",
    "GET", `/admin/issuers/${T.iss.address}/credentials`, null, holder.tokenTS,
    `/admin/issuers/${G.iss.address}/credentials`, null, holder.tokenGO);
  for (const [name, mk] of [
    ["lô rỗng → 400", (S) => batch(S, [])],
    ["mã trùng → 400", (S) => batch(S, [S.b.vcIds[0], S.b.vcIds[0]])],
    ["action lạ → 400", (S) => batch(S, [S.b.vcIds[0]], { action: "xoa" })],
    ["kèm trường lạ → 400", (S) => batch(S, [S.b.vcIds[0]], { thua: 1 })],
    ["lý do > 64 byte → 400", (S) => batch(S, [S.b.vcIds[0]], { reason: "x".repeat(65) })],
    ["mã không tồn tại → 404", (S) => batch(S, [S.b.vcIds[0], "urn:uuid:khong-ton-tai-l"])],
  ]) {
    await both(`POST /admin/credentials/batch — ${name}`, "POST",
      "/admin/credentials/batch", mk(T), A.tokenTS, "/admin/credentials/batch", mk(G), A.tokenGO);
  }
  // VC[3] da bi issuer thu hoi truoc → lo phai BO QUA no, doi VC[2].
  const [bT, bG] = await both("POST /admin/credentials/batch — thu hồi 2 mục, 1 mục đã thu hồi", "POST",
    "/admin/credentials/batch", batch(T, [T.b.vcIds[2], T.b.vcIds[3]]), A.tokenTS,
    "/admin/credentials/batch", batch(G, [G.b.vcIds[2], G.b.vcIds[3]]), A.tokenGO);
  const cnt = (r) => `${r.data?.data?.changed?.length}/${r.data?.data?.skipped?.length}/${r.data?.data?.stale?.length}`;
  valueCheck("Lô: đổi 1, bỏ qua 1, cũ 0 ở cả hai", cnt(bT) === "1/1/0" && cnt(bG) === "1/1/0", `TS=${cnt(bT)} GO=${cnt(bG)}`);
  await both("POST /admin/credentials/batch — vai trò issuer → 403", "POST",
    "/admin/credentials/batch", batch(T, [T.b.vcIds[0]]), T.iss.tokenTS,
    "/admin/credentials/batch", batch(G, [G.b.vcIds[0]]), G.iss.tokenGO);
  await both("POST /issuer/review/batch — offline không có quan hệ uỷ quyền → 403", "POST",
    "/issuer/review/batch", batch(T, [T.b.vcIds[0]]), T.iss.tokenTS,
    "/issuer/review/batch", batch(G, [G.b.vcIds[0]]), G.iss.tokenGO);
  await both("GET /issuer/review/{addr}/credentials — offline → 403", "GET",
    `/issuer/review/${T.iss.address}/credentials`, null, T.iss.tokenTS,
    `/issuer/review/${G.iss.address}/credentials`, null, G.iss.tokenGO);

  // --- S2 (vong 89): phan trang ?limit=&offset= o 5 tuyen danh sach; moi ben dung issuer/lo rieng (bai hoc 7) ---
  {
    const pg = [
      ["GET /issuer/credentials", (S) => ["/issuer/credentials", S.iss]],
      ["GET /admin/issuers/{addr}/credentials", (S) => [`/admin/issuers/${S.iss.address}/credentials`, A]],
      ["GET /issuer/review/{addr}/credentials", (S) => [`/issuer/review/${S.iss.address}/credentials`, S.iss]],
      ["GET /holder/shares", () => ["/holder/shares", holder]],
      ["GET /verify/history", () => ["/verify/history", holder]],
    ];
    for (const [name, mk] of pg) {
      const [pT, aT] = mk(T), [pG, aG] = mk(G);
      const one = (qs) => both(`${name}${qs} `, "GET", pT + qs, null, aT.tokenTS ?? aT.token, pG + qs, null, aG.tokenGO ?? aG.token);
      for (const qs of ["?limit=101", "?limit=0", "?limit=-1", "?limit=abc", "?offset=-1", "?offset=abc", "?offset=2147483648", "?thua=1", "?limit=2&thua=1"]) {
        const [rT, rG] = await one(qs);
        valueCheck(`${name}${qs} → 400 ở cả hai, thông điệp nhắc đúng khoá`, [rT, rG].every((r) => r.status === 400 && new RegExp(qs.replace(/^\?(limit=2&)?/, "").split("=")[0]).test(JSON.stringify(r.data))), `TS=${rT.status} ${JSON.stringify(rT.data?.error)?.slice(0, 70)} | GO=${rG.status} ${JSON.stringify(rG.data?.error)?.slice(0, 70)}`);
      }
      if (name.includes("review")) continue; // offline luon 403 (khong co quan he uy quyen): phan trang that kiem o tx-binding
      const [pgT, pgG] = await one("?limit=2&offset=0");
      valueCheck(`${name}?limit=2 → 200, mảng ≤ 2 phần tử ở cả hai`, [pgT, pgG].every((r) => r.status === 200 && Array.isArray(r.data?.data) && r.data.data.length <= 2), `TS=${pgT.data?.data?.length} GO=${pgG.data?.data?.length}`);
      if (name === "GET /issuer/credentials" || name.includes("/admin/issuers")) {
        valueCheck(`${name}?limit=2 → đúng 2 phần tử (lô 4 văn bằng) ở cả hai`, [pgT, pgG].every((r) => r.data?.data?.length === 2), `TS=${pgT.data?.data?.length} GO=${pgG.data?.data?.length}`);
        const [p2T, p2G] = await one("?limit=2&offset=2");
        const idsOf = (r) => (r.data?.data ?? []).map((x) => x.vc_id);
        valueCheck(`${name}: trang 2 không trùng trang 1, cùng độ dài ở cả hai`,
          [[pgT, p2T], [pgG, p2G]].every(([x, y]) => y.status === 200 && idsOf(y).length === 2 && !idsOf(y).some((id) => idsOf(x).includes(id))), `TS=${idsOf(p2T).length} GO=${idsOf(p2G).length}`);
      }
    }
    // loc theo goc Merkle (admin): moi ben mot lo 4 van bang
    const [mT, mG] = await both("GET /admin/issuers/{addr}/credentials?merkleRoot=<gốc lô> → 200", "GET",
      `/admin/issuers/${T.iss.address}/credentials?merkleRoot=${T.b.root}`, null, A.tokenTS, `/admin/issuers/${G.iss.address}/credentials?merkleRoot=${G.b.root}`, null, A.tokenGO);
    valueCheck("?merkleRoot=<gốc lô>: đúng 4 phần tử, đều mang gốc đó ở cả hai", [[mT, T], [mG, G]].every(([r, S]) => r.data?.data?.length === 4 && r.data.data.every((x) => (x.merkle_root ?? x.merkleRoot) === S.b.root)), `TS=${mT.data?.data?.length} GO=${mG.data?.data?.length}`);
    const [mnT, mnG] = await both("GET /admin/issuers/{addr}/credentials?merkleRoot=<gốc lạ> → 200 rỗng", "GET",
      `/admin/issuers/${T.iss.address}/credentials?merkleRoot=0x${"ab".repeat(32)}`, null, A.tokenTS, `/admin/issuers/${G.iss.address}/credentials?merkleRoot=0x${"ab".repeat(32)}`, null, A.tokenGO);
    valueCheck("?merkleRoot=<gốc lạ>: mảng rỗng ở cả hai", [mnT, mnG].every((r) => r.status === 200 && r.data?.data?.length === 0), `TS=${mnT.data?.data?.length} GO=${mnG.data?.data?.length}`);
    for (const bad of ["xyz", "0x1234", `0x${"AB".repeat(32)}`]) {
      const [rT, rG] = await both(`GET /admin/issuers/{addr}/credentials?merkleRoot=${bad.slice(0, 8)}… sai định dạng → 400`, "GET",
        `/admin/issuers/${T.iss.address}/credentials?merkleRoot=${bad}`, null, A.tokenTS, `/admin/issuers/${G.iss.address}/credentials?merkleRoot=${bad}`, null, A.tokenGO);
      valueCheck(`?merkleRoot=${bad.slice(0, 8)}…: 400 nhắc merkleRoot ở cả hai`, [rT, rG].every((r) => r.status === 400 && /merkleRoot/.test(JSON.stringify(r.data))), `TS=${rT.status} GO=${rG.status}`);
    }
  }

  // --- S2 (vong 90): lo >= 5 van bang CUNG issued_at => thu tu phu (vc_id) quyet dinh; duyet limit=2 phai on dinh ---
  // Moi ben dung issuer/lo rieng (bai hoc 7) nen vc_id khac nhau giua hai ben; so sanh cau truc thu tu va tinh day du.
  {
    const SAME = new Date(Date.now() - 120_000).toISOString();
    const issueTies = async (S) => {
      const who = { ...S.iss, token: S.iss[S.tok] };
      const idx = await freeIndices(S.call_, who, 5);
      const b = buildBatch(S.base, who, S.h1, idx, { fields: { "vnu:degreeName": "Cung issued_at" } });
      const body = batchBody(b); body.items.forEach((it) => { it.issuedAt = SAME; });
      const r = await S.call_("POST", "/issuer/credentials", body, who.token);
      return { r, b };
    };
    const tT = await issueTies(T), tG = await issueTies(G);
    valueCheck("Lô 5 văn bằng cùng issued_at: cấp được (201) ở cả hai", tT.r.status === 201 && tG.r.status === 201, `TS=${tT.r.status} GO=${tG.r.status}`);
    const walk = async (S, tk, limit) => {
      const ids = []; let pages = 0;
      for (let off = 0; pages < 30; off += limit, pages++) {
        const r = await call(S.base, "GET", `/issuer/credentials?limit=${limit}&offset=${off}`, null, S.iss[tk]);
        if (r.status !== 200) return { err: r.status, ids };
        const arr = r.data?.data ?? [];
        ids.push(...arr.map((x) => x.vc_id ?? x.vcId));
        if (arr.length < limit) break;
      }
      return { ids };
    };
    const rows_ = async (S, tk) => (await call(S.base, "GET", "/issuer/credentials?limit=100", null, S.iss[tk])).data?.data ?? [];
    const sig = (list) => { // hoa tiet nhom theo issued_at, vi du "5,4" => hai ben phai trung hoa tiet
      const g = []; let last = null;
      for (const x of list) { const t = x.issued_at ?? x.issuedAt; if (t === last) g[g.length - 1]++; else { g.push(1); last = t; } }
      return g.join(",");
    };
    const fullT = await rows_(T, "tokenTS"), fullG = await rows_(G, "tokenGO");
    const wT = await walk(T, "tokenTS", 2), wG = await walk(G, "tokenGO", 2);
    const idsOfFull = (l) => l.map((x) => x.vc_id ?? x.vcId);
    valueCheck("Duyệt limit=2: nối các trang == danh sách đầy đủ (đúng thứ tự, không trùng, không sót) ở cả hai",
      [[wT, fullT], [wG, fullG]].every(([w, f]) => !w.err && new Set(w.ids).size === w.ids.length && f.length === 9 && JSON.stringify(w.ids) === JSON.stringify(idsOfFull(f))),
      `TS=${wT.ids.length}/${fullT.length} GO=${wG.ids.length}/${fullG.length}`);
    const tieSorted = (f) => f.every((x, i) => i === 0 || (() => {
      const a = f[i - 1], tp = a.issued_at ?? a.issuedAt, tc = x.issued_at ?? x.issuedAt;
      return new Date(tp) > new Date(tc) || (tp === tc && (a.vc_id ?? a.vcId) < (x.vc_id ?? x.vcId));
    })());
    valueCheck("Nhóm cùng issued_at: vc_id tăng dần (thứ tự phụ xác định) ở cả hai", tieSorted(fullT) && tieSorted(fullG), `TS=${tieSorted(fullT)} GO=${tieSorted(fullG)}`);
    valueCheck("Nhóm cùng issued_at cuối danh sách đúng 5 văn bằng ở cả hai (nhóm 4 văn bằng cũ có thể lệch ms, không so)", sig(fullT).split(",").pop() === "5" && sig(fullG).split(",").pop() === "5", `TS=${sig(fullT)} GO=${sig(fullG)}`);
    // duyet limit=3 cho thay ranh gioi trang cat ngang nhom hoa
    const w3T = await walk(T, "tokenTS", 3), w3G = await walk(G, "tokenGO", 3);
    valueCheck("Duyệt limit=3 cũng cho cùng thứ tự với danh sách đầy đủ ở cả hai", JSON.stringify(w3T.ids) === JSON.stringify(idsOfFull(fullT)) && JSON.stringify(w3G.ids) === JSON.stringify(idsOfFull(fullG)), `TS=${w3T.ids.length} GO=${w3G.ids.length}`);
  }

  // --- Vong 51 (P-2): thu hoi CA LO (admin_revoke_root) + truong `batch` cua GET /admin/credentials/{vcId} ---
  // Moi ben dung lo cua rieng minh (bai hoc 7). Offline: bo qua xac minh giao dich, batch.revoked luon false.
  const bTS = await call(TS, "GET", `/admin/credentials/${enc(T.b.vcIds[0])}`, null, A.tokenTS);
  const bGO = await call(GO, "GET", `/admin/credentials/${enc(G.b.vcIds[0])}`, null, A.tokenGO);
  compare("GET /admin/credentials/{vcId} — có trường batch {root,count,revoked,revokedAt}", bTS, bGO);
  valueCheck("batch: root = gốc của lô, count = 4, revoked=false, revokedAt=null ở cả hai",
    [[bTS, T], [bGO, G]].every(([r, S]) => r.data?.data?.batch?.root === S.b.root && r.data.data.batch.count === 4
      && r.data.data.batch.revoked === false && r.data.data.batch.revokedAt === null),
    `TS=${JSON.stringify(bTS.data?.data?.batch)} GO=${JSON.stringify(bGO.data?.data?.batch)}`);
  const rr = (S, over = {}) => ({ reason: "Gian lan lo", txHash: fakeTx, ...over });
  // 92.2 (D1+D2, dac ta 03/12/2026): CHI root thu hoi lo. Thu tu kiem: hinh dang (400) -> quyen root (403) -> 404 -> xac minh giao dich.
  // Vai tro root gieo vao CSDL kiem thu (offline: actor.role phai la root, authority.go/ts assertRootAuthority).
  const RT = await withDid(await makeActor("root", "Root thu hoi lo"));
  const q92b = (sql) => execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
    "-d", process.env.DB_NAME ?? "vnu_trust_test", "-v", "ON_ERROR_STOP=1", "-Atc", sql], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
  if ((process.env.DB_NAME ?? "vnu_trust_test") === "vnu_trust") throw new Error("tu choi doi CSDL dev");
  const rowsOf = (root) => q92b(`SELECT status || ':' || count(*) FROM credentials WHERE merkle_root = '${root}' GROUP BY status ORDER BY status`).split("\n").filter(Boolean).join(",");
  const tk = (S, R) => (S === T ? R.tokenTS : R.tokenGO);
  for (const [name, root, mk, tokOf, want] of [
    ["gốc sai định dạng, admin → 400 (hình dạng đứng trước rào root)", () => "0x1234", (S) => rr(S), () => A, 400],
    ["kèm trường lạ, admin → 400", (S) => S.b.root, (S) => rr(S, { thua: 1 }), () => A, 400],
    ["lý do > 64 byte, admin → 400", (S) => S.b.root, (S) => rr(S, { reason: "x".repeat(65) }), () => A, 400],
    ["lý do 1 ký tự, admin → 400", (S) => S.b.root, (S) => rr(S, { reason: "x" }), () => A, 400],
    ["thiếu txHash, admin → 400", (S) => S.b.root, (S) => ({ reason: "Gian lan lo" }), () => A, 400],
    ["gốc không có trong CSDL, admin → 403 (rào root đứng TRƯỚC 404)", () => hex(new Uint8Array(32).fill(9)), (S) => rr(S), () => A, 403],
    ["gốc không có trong CSDL, root → 404", () => hex(new Uint8Array(32).fill(9)), (S) => rr(S), () => RT, 404],
    ["kèm trường lạ, root → 400", (S) => S.b.root, (S) => rr(S, { thua: 1 }), () => RT, 400],
    ["vai trò holder → 403", (S) => S.b.root, (S) => rr(S), () => holder, 403],
    ["issuer → 403", (S) => S.b.root, (S) => rr(S), (S) => S.iss, 403],
  ]) {
    const [xT, xG] = await both(`POST /admin/batches/{root}/revoke — ${name}`, "POST",
      `/admin/batches/${root(T)}/revoke`, mk(T), tk(T, tokOf(T)), `/admin/batches/${root(G)}/revoke`, mk(G), tk(G, tokOf(G)));
    valueCheck(`  ↳ mã đúng ${want} ở cả hai (không chỉ giống nhau)`, [xT, xG].every((r) => r.status === want), `TS=${xT.status} GO=${xG.status}`);
  }
  // Lo thu hai cua MOT ISSUER RIENG (de bit thu hoi cua lo chinh o phan /status phia sau khong bi doi): root se thu hoi lo nay;
  // lo chinh (T.b) chi dung de chung minh thu hoi goc KHONG cham hang cua goc khac va admin bi 403 khong doi gi.
  const second = async (S) => {
    const iss2 = await withDid(await makeActor("issuer", `Issuer lo thu hai ${S.tag}`));
    const who = { ...iss2, token: iss2[S.tok] };
    const b2 = buildBatch(S.base, who, S.h1, await freeIndices(S.call_, who, 3), { fields: { "vnu:degreeName": "Lo thu hai (root thu hoi)" } });
    const r = await S.call_("POST", "/issuer/credentials", batchBody(b2), who.token);
    return { r, b: b2 };
  };
  const sT = await second(T), sG = await second(G);
  valueCheck("D2 tiền đề: cấp lô thứ hai (3 văn bằng, issuer riêng) → 201 ở cả hai", sT.r.status === 201 && sG.r.status === 201, `TS=${sT.r.status} GO=${sG.r.status}`);
  const beforeT = rowsOf(T.b.root), beforeG = rowsOf(G.b.root);
  valueCheck("D2 tiền đề: lô chính còn 2 active + 2 revoked, lô thứ hai 3 active, ở cả hai",
    beforeT === "active:2,revoked:2" && beforeG === "active:2,revoked:2" && rowsOf(sT.b.root) === "active:3" && rowsOf(sG.b.root) === "active:3",
    `TS=${beforeT} / ${rowsOf(sT.b.root)} GO=${beforeG} / ${rowsOf(sG.b.root)}`);
  // admin thuong thu hoi lo THAT (lo thu hai) -> 403, KHONG hang nao doi, khong audit.
  const [adT, adG] = await both("POST /admin/batches/{root}/revoke — admin thường, lô có thật → 403", "POST",
    `/admin/batches/${sT.b.root}/revoke`, rr(sT), A.tokenTS, `/admin/batches/${sG.b.root}/revoke`, rr(sG), A.tokenGO);
  valueCheck("D1: admin thường thu hồi lô → 403 thông điệp nêu root, ở cả hai",
    [adT, adG].every((r) => r.status === 403 && /root/i.test(JSON.stringify(r.data))), `TS=${adT.status} ${JSON.stringify(adT.data)?.slice(0, 90)} GO=${adG.status} ${JSON.stringify(adG.data)?.slice(0, 90)}`);
  valueCheck("D1: sau 403 của admin, không hàng nào đổi (lô thứ hai vẫn active:3) ở cả hai",
    rowsOf(sT.b.root) === "active:3" && rowsOf(sG.b.root) === "active:3", `TS=${rowsOf(sT.b.root)} GO=${rowsOf(sG.b.root)}`);
  const auditN = (root) => Number(q92b(`SELECT count(*) FROM audit_log WHERE action='vc.revoke_root' AND target='${root}'`));
  valueCheck("D1: admin bị 403 không để lại audit vc.revoke_root", auditN(sT.b.root) === 0 && auditN(sG.b.root) === 0, `TS=${auditN(sT.b.root)} GO=${auditN(sG.b.root)}`);
  // root thu hoi lo that -> 200 + D2: moi hang cung merkle_root -> revoked.
  const [rvT, rvG] = await both("POST /admin/batches/{root}/revoke — root, lô có thật (offline) → 200", "POST",
    `/admin/batches/${sT.b.root}/revoke`, rr(sT), RT.tokenTS, `/admin/batches/${sG.b.root}/revoke`, rr(sG), RT.tokenGO);
  valueCheck("thu hồi lô: {root, revoked:true, count:3} ở cả hai",
    [[rvT, sT], [rvG, sG]].every(([r, S]) => r.status === 200 && r.data?.data?.root === S.b.root && r.data.data.revoked === true && r.data.data.count === 3),
    `TS=${JSON.stringify(rvT.data?.data)} GO=${JSON.stringify(rvG.data?.data)}`);
  valueCheck("D2: thu hồi gốc xong, MỌI hàng credentials cùng merkle_root có status='revoked' (revoked:3) ở cả hai",
    rowsOf(sT.b.root) === "revoked:3" && rowsOf(sG.b.root) === "revoked:3", `TS=${rowsOf(sT.b.root)} GO=${rowsOf(sG.b.root)}`);
  valueCheck("D2: hàng của gốc KHÁC không đổi (lô chính vẫn active:2,revoked:2) ở cả hai",
    rowsOf(T.b.root) === beforeT && rowsOf(G.b.root) === beforeG, `TS=${rowsOf(T.b.root)} GO=${rowsOf(G.b.root)}`);
  valueCheck("D2: audit vc.revoke_root đúng 1 hàng cho gốc đã thu hồi ở cả hai", auditN(sT.b.root) === 1 && auditN(sG.b.root) === 1, `TS=${auditN(sT.b.root)} GO=${auditN(sG.b.root)}`);
  // Thu hoi lan hai cung goc: backend khong doi hang nao them (idempotent o chi muc) - khong khang dinh ma, chi khang dinh khong hong.
  const [rr2T, rr2G] = await both("POST /admin/batches/{root}/revoke — root, lô đã thu hồi (lần hai)", "POST",
    `/admin/batches/${sT.b.root}/revoke`, rr(sT), RT.tokenTS, `/admin/batches/${sG.b.root}/revoke`, rr(sG), RT.tokenGO);
  valueCheck("D2: thu hồi lần hai không làm đổi hàng nào (vẫn revoked:3) ở cả hai", rowsOf(sT.b.root) === "revoked:3" && rowsOf(sG.b.root) === "revoked:3", `TS=${rr2T.status}/${rowsOf(sT.b.root)} GO=${rr2G.status}/${rowsOf(sG.b.root)}`);

  // --- GET /status/{issuer}/{purpose}: so SAU GIAI NEN ---
  // Luc nay: VC[2], VC[3] thu hoi; VC[0], VC[1] con hoat dong; khong VC nao dang ngung.
  for (const purpose of ["revocation", "suspension"]) {
    const [sT, sG] = [await call(TS, "GET", `/status/${T.iss.address}/${purpose}`), await call(GO, "GET", `/status/${G.iss.address}/${purpose}`)];
    compare(`GET /status/{issuer}/${purpose} — hình dạng tài liệu`, wrapDoc(sT), wrapDoc(sG));
    const bt = bitsOf(sT.data), bg = bitsOf(sG.data);
    const want = (S) => (purpose === "revocation" ? [false, false, true, true] : [false, false, false, false]).map((v, i) => [S.b.indices[i], v]);
    const okBits = bt?.length === 16384 && bg?.length === 16384
      && want(T).every(([i, v]) => bitAt(bt, i) === v) && want(G).every(([i, v]) => bitAt(bg, i) === v)
      && [...bt].reduce((n, x) => n + x.toString(2).replace(/0/g, "").length, 0) === (purpose === "revocation" ? 2 : 0)
      && [...bg].reduce((n, x) => n + x.toString(2).replace(/0/g, "").length, 0) === (purpose === "revocation" ? 2 : 0);
    valueCheck(`/status ${purpose}: giải nén 16384 byte, đúng bit của từng văn bằng ở cả hai`, okBits, `TS len=${bt?.length} GO len=${bg?.length}`);
    valueCheck(`/status ${purpose}: issuer của tài liệu đúng DID, vnu:chainAnchor.source = db-index ở cả hai`,
      sT.data?.issuer === T.iss.did && sG.data?.issuer === G.iss.did
      && sT.data?.["vnu:chainAnchor"]?.source === "db-index" && sG.data?.["vnu:chainAnchor"]?.source === "db-index",
      `TS=${sT.data?.["vnu:chainAnchor"]?.source} GO=${sG.data?.["vnu:chainAnchor"]?.source}`);
  }
  compare("GET /status/{issuer}/foo → 400", wrapDoc(await call(TS, "GET", `/status/${T.iss.address}/foo`)), wrapDoc(await call(GO, "GET", `/status/${T.iss.address}/foo`)));
  compare("GET /status/khong-phai-dia-chi/revocation → 400", wrapDoc(await call(TS, "GET", "/status/khong-phai/revocation")), wrapDoc(await call(GO, "GET", "/status/khong-phai/revocation")));
  compare("GET /status/{issuer chưa cấp gì}/revocation", wrapDoc(await call(TS, "GET", `/status/${"0x" + "5".repeat(64)}/revocation`)), wrapDoc(await call(GO, "GET", `/status/${"0x" + "5".repeat(64)}/revocation`)));

  // --- Chia se + xac minh 7 buoc tren lo moi ---
  const share = async (S) => {
    const doc = S.b.docs[0];
    const vp = plainVp(S.h1.did, [doc]);
    // GD3 (C4): than chia se mang `blob`, khong con ghim IPFS.
    const pres = await S.call_("POST", "/holder/presentations", {
      vpId: `urn:uuid:${crypto.randomUUID()}`, blob: fakeShareBlob(),
      vpHash: sha3v(vp), proofValue: S.h1.sign(canon(vp)),
    }, S.h1[S.tok]);
    return { vp, pres, token: pres.data?.data?.share?.token };
  };
  const shT = await share(T), shG = await share(G);
  compare("POST /holder/presentations — VC còn hiệu lực → 201", shT.pres, shG.pres);
  const [vT, vG] = await both("POST /verify/share/{token} — 7 bước", "POST", `/verify/share/${shT.token}`, { vp: shT.vp }, null,
    `/verify/share/${shG.token}`, { vp: shG.vp }, null);
  const passVec = (r) => JSON.stringify((r.data?.data?.checks ?? []).map((c) => [c.name, c.passed, c.advisory]));
  valueCheck("Xác minh: cùng 7 bước, cùng kết quả từng bước, overallValid=true ở cả hai",
    passVec(vT) === passVec(vG) && vT.data?.data?.overallValid === true && vG.data?.data?.overallValid === true && vT.data.data.checks.length === 7,
    `TS=${vT.data?.data?.overallValid}/${vT.data?.data?.checks?.length} GO=${vG.data?.data?.overallValid}/${vG.data?.data?.checks?.length}`);
  const forge = (S, sh) => { const x = structuredClone(sh.vp); x.verifiableCredential[0].credentialSubject.degree = "Tien si"; return x; };
  const [fT, fG] = await both("POST /verify/share/{token} — bản trình bày bị sửa", "POST", `/verify/share/${shT.token}`, { vp: forge(T, shT) }, null,
    `/verify/share/${shG.token}`, { vp: forge(G, shG) }, null);
  valueCheck("Bản bị sửa: cả hai báo KHÔNG hợp lệ, cùng các bước đỏ",
    passVec(fT) === passVec(fG) && fT.data?.data?.overallValid === false && fG.data?.data?.overallValid === false,
    `TS=${fT.data?.data?.overallValid} GO=${fG.data?.data?.overallValid}`);
  // Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D4): máy chủ không còn biết VC nào của ai nên bỏ phép "VC đã thu hồi → 400" khi TẠO
  // VP; thu hồi vẫn bị bắt ở bước 5 lúc XÁC MINH (kiểm bên dưới). Phép thay: bước 5b (người nhận ≠ holder của VP).
  const revDoc = (S) => S.b.docs[3];
  const vpRev = (S) => plainVp(S.h1.did, [revDoc(S)]);
  const shRev = async (S) => (await S.call_("POST", "/holder/presentations", {
    vpId: `urn:uuid:${crypto.randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3v(vpRev(S)), proofValue: S.h1.sign(canon(vpRev(S))),
  }, S.h1[S.tok]));
  const [rvPT, rvPG] = [await shRev(T), await shRev(G)];
  compare("POST /holder/presentations — VC đã thu hồi vẫn tạo được VP (201), không biết vcId", rvPT, rvPG);
  const [rvT2, rvG2] = await both("POST /verify/share/{token} — VC đã thu hồi", "POST", `/verify/share/${rvPT.data?.data?.share?.token}`, { vp: vpRev(T) }, null,
    `/verify/share/${rvPG.data?.data?.share?.token}`, { vp: vpRev(G) }, null);
  valueCheck("Xác minh VC đã thu hồi: overallValid=false, cùng các bước đỏ ở cả hai",
    passVec(rvT2) === passVec(rvG2) && rvT2.data?.data?.overallValid === false && rvG2.data?.data?.overallValid === false,
    `TS=${rvT2.data?.data?.overallValid} GO=${rvG2.data?.data?.overallValid}`);
  // 5b: VP của h2 chứa VC cấp cho h1 (credentialSubject.id = h1.did ≠ holder của VP = h2.did).
  const vpMis = (S) => plainVp(S.h2.did, [S.b.docs[0]]);
  const shMis = (S) => S.call_("POST", "/holder/presentations", {
    vpId: `urn:uuid:${crypto.randomUUID()}`, blob: fakeShareBlob(), vpHash: sha3v(vpMis(S)), proofValue: S.h2.sign(canon(vpMis(S))),
  }, S.h2[S.tok]);
  const [mpT, mpG] = [await shMis(T), await shMis(G)];
  compare("POST /holder/presentations — holder khác đem VC của người khác trình bày → 201 (máy chủ không biết)", mpT, mpG);
  const [mvT0, mvG0] = await both("POST /verify/share/{token} — 5b: credentialSubject.id không khớp holder của VP", "POST",
    `/verify/share/${mpT.data?.data?.share?.token}`, { vp: vpMis(T) }, null, `/verify/share/${mpG.data?.data?.share?.token}`, { vp: vpMis(G) }, null);
  const s7 = (r) => (r.data?.data?.checks ?? []).find((c) => c.name === "Nội dung văn bằng khớp bản neo trên chuỗi");
  valueCheck("5b: overallValid=false, bước 7 đỏ với thông điệp 'credentialSubject.id không khớp người nhận đã ghi' ở cả hai",
    [mvT0, mvG0].every((r) => r.data?.data?.overallValid === false && s7(r)?.passed === false && /credentialSubject\.id không khớp người nhận đã ghi/.test(s7(r)?.detail ?? "")),
    `TS=${s7(mvT0)?.detail} GO=${s7(mvG0)?.detail}`);

  // 59.2: thong diep loi phai GIONG nhau (compare() chi so ma + hinh dang). Phong bi: exactKeys -> role -> kid theo role -> kid trung -> kich thuoc.
  const sameMsg = (name, st, re, a, b) => valueCheck(name,
    a.status === st && b.status === st && re.test(a.data?.error ?? "") && re.test(b.data?.error ?? "") && a.data?.error === b.data?.error,
    `TS=${a.status} ${a.data?.error} | GO=${b.status} ${b.data?.error}`);
  const chk = (S, mut) => S.call_("POST", "/issuer/credentials/check", noTx(S, mut), S.iss[S.tok]);
  // Dac ta doi o GD5 (DESIGN_HOLDER_CUSTODY E1): /check khong con 400 cho loi phong bi ma tra 200 {ok:false, problems:[{index,vcId,message}]};
  // message van la DUNG thong diep cua tuyen cap that (nen van phai giong het nhau o hai backend).
  // Tien de cua ca nay: lo S.b DA DUOC CAP o buoc tren, nen kiem kho (gom MOI loi, dung E1) tra them cac loi "da duoc ghi nhan"
  // (vcId / goc / chi so). Do khong phai loi phong bi nen loai ra truoc khi dem; ky vong that: dung MOT loi phong bi, o muc 0, dung thong diep.
  const isDup = (m) => /đã được ghi nhận|đã được cấp cho một văn bằng khác/.test(m ?? "");
  const envProbs = (r) => (r.data?.data?.problems ?? []).filter((p) => !isDup(p.message));
  const sameProb = (name, re, a, b) => valueCheck(name,
    [a, b].every((r) => r.status === 200 && r.data?.data?.ok === false && envProbs(r).length === 1
      && envProbs(r)[0].index === 0 && re.test(envProbs(r)[0].message ?? "") && r.data.data.problems[0].message === envProbs(r)[0].message)
      && envProbs(a)[0]?.message === envProbs(b)[0]?.message,
    `TS=${a.status} ${JSON.stringify(a.data?.data ?? a.data)?.slice(0, 200)} | GO=${b.status} ${JSON.stringify(b.data?.data ?? b.data)?.slice(0, 200)}`);
  sameProb("59.2/E1 phong bi: kid muc holder la dia chi -> cung 200 {ok:false} + problems[0].message 'kid phải là địa chỉ hoặc nhãn hộp thư'",
    /^Phong bì không hợp lệ: kid phải là địa chỉ hoặc nhãn hộp thư$/,
    await chk(T, (x) => { x.items[0].envelope.recipients[0].kid = T.h1.address; }),
    await chk(G, (x) => { x.items[0].envelope.recipients[0].kid = G.h1.address; }));
  sameProb("59.2/E1 phong bi: role sai -> cung 200 {ok:false} + problems[0].message 'role phải là holder hoặc issuer'",
    /^Phong bì không hợp lệ: role phải là holder hoặc issuer$/,
    await chk(T, (x) => { x.items[0].envelope.recipients[0].role = "verifier"; }),
    await chk(G, (x) => { x.items[0].envelope.recipients[0].role = "verifier"; }));
  // Dac ta doi 59.2 (tran 20 VC thay cho vcIds): VP khong co 1..20 van bang -> 400 + thong diep tran, o /verify/share/:token va /record.
  const VP_MSG = "Bản trình bày phải có từ 1 đến 20 văn bằng";
  const vpShape = (S, vcs) => ({ ...plainVp(S.h1.did, [S.b.docs[0]]), verifiableCredential: vcs });
  const vpCases = [
    ["0 văn bằng", (S) => []],
    ["21 văn bằng", (S) => Array.from({ length: 21 }, () => S.b.docs[0])],
    ["verifiableCredential không phải mảng", (S) => S.b.docs[0]],
  ];
  for (const [label, mk] of vpCases) {
    for (const route of ["", "/record"]) {
      const [a, b] = [
        await call(TS, "POST", `/verify/share/${shT.token}${route}`, { vp: vpShape(T, mk(T)) }, route ? A.tokenTS : null),
        await call(GO, "POST", `/verify/share/${shG.token}${route}`, { vp: vpShape(G, mk(G)) }, route ? A.tokenGO : null)];
      compare(`59.2 POST /verify/share/{token}${route} — VP ${label} → 400`, a, b);
      sameMsg(`59.2 POST /verify/share/{token}${route} — VP ${label}: cùng thông điệp trần`, 400,
        new RegExp(`^${VP_MSG}$`), a, b);
    }
  }

  { // khoi rieng: ten bien khong dung voi doan sau
  // --- Chia se co han (GD3, DESIGN_HOLDER_CUSTODY C4): blob thay ipfsCid ---
  const blobSent = fakeShareBlob();
  const shBody = (S, extra = {}) => {
    const doc = S.b.docs[0]; const vp = plainVp(S.h1.did, [doc]);
    return { vpId: `urn:uuid:${crypto.randomUUID()}`, blob: blobSent,
      vpHash: sha3v(vp), proofValue: S.h1.sign(canon(vp)), ...extra };
  };
  const mkSh = (S) => S.call_("POST", "/holder/presentations", shBody(S), S.h1[S.tok]);
  const [cT, cG] = [await mkSh(T), await mkSh(G)];
  compare("C4 POST /holder/presentations kèm blob → 201", cT, cG);
  const [gT, gG] = [await T.call_("GET", `/verify/share/${cT.data?.data?.share?.token}`), await G.call_("GET", `/verify/share/${cG.data?.data?.share?.token}`)];
  compare("C4 GET /verify/share/{token} → 200, trả blob", gT, gG);
  valueCheck("C4 GET share trả ĐÚNG blob đã gửi và không còn ipfsCid ở cả hai",
    canon(gT.data?.data?.blob) === canon(blobSent) && canon(gG.data?.data?.blob) === canon(blobSent)
      && !("ipfsCid" in (gT.data?.data ?? {})) && !("ipfsCid" in (gG.data?.data ?? {})),
    `TS=${gT.status} ${JSON.stringify(gT.data?.data?.blob)?.slice(0,50)} GO=${gG.status} ${JSON.stringify(gG.data?.data?.blob)?.slice(0,50)}`);
  const c4oldT = await T.call_("POST", "/holder/presentations", shBody(T, { ipfsCid: "bafkrei" + "a".repeat(52) }), T.h1[T.tok]);
  const c4oldG = await G.call_("POST", "/holder/presentations", shBody(G, { ipfsCid: "bafkrei" + "a".repeat(52) }), G.h1[G.tok]);
  compare("C4 POST /holder/presentations kèm ipfsCid (trường lạ) → 400", c4oldT, c4oldG);
  const dT = await T.call_("DELETE", `/holder/shares/${cT.data?.data?.share?.token}`, null, T.h1[T.tok]);
  const dG = await G.call_("DELETE", `/holder/shares/${cG.data?.data?.share?.token}`, null, G.h1[G.tok]);
  compare("C4 DELETE /holder/shares/{token} → 200", dT, dG);
  const [rvT, rvG] = [await T.call_("GET", `/verify/share/${cT.data?.data?.share?.token}`), await G.call_("GET", `/verify/share/${cG.data?.data?.share?.token}`)];
  compare("C4 GET /verify/share/{token} sau thu hồi → 410", rvT, rvG);
  // 99.4: phan hoi mo lien ket chia se KHONG duoc nam trong cache (ban ma cu co the song sau thu hoi). Ca 200 lan 410.
  valueCheck("99 GET /verify/share/{token} 200 và 410 (thu hồi) đều có Cache-Control no-store ở cả hai",
    [gT, gG, rvT, rvG].every((r) => /no-store/i.test(r.cc)),
    `200: TS="${gT.cc}" GO="${gG.cc}" | 410: TS="${rvT.cc}" GO="${rvG.cc}"`);
  // 99.4: HET HAN -> 410 cung ma o hai backend (chia se moi, dung nguoi so huu rieng cua tung ben; dat expires_at ve qua khu o CSDL test).
  if (!live) {
    const q99 = (sql) => execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
      "-d", process.env.DB_NAME ?? "vnu_trust_test", "-v", "ON_ERROR_STOP=1", "-Atc", sql], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
    if ((process.env.DB_NAME ?? "vnu_trust_test") === "vnu_trust") throw new Error("tu choi doi CSDL dev");
    const [eT, eG] = [await mkSh(T), await mkSh(G)];
    const [tkT, tkG] = [eT.data?.data?.share?.token, eG.data?.data?.share?.token];
    valueCheck("99 tiền đề: tạo được hai chia se mới để cho hết hạn (201) và token hợp lệ 32 ký tự [A-Za-z0-9_-]",
      eT.status === 201 && eG.status === 201 && [tkT, tkG].every((t) => /^[A-Za-z0-9_-]{32}$/.test(t ?? "")), `TS=${eT.status} ${tkT} GO=${eG.status} ${tkG}`);
    let upd = "ok";
    try { for (const t of [tkT, tkG]) q99(`UPDATE share_blobs SET expires_at = now() - interval '1 hour' WHERE token = '${t}'; UPDATE share_tokens SET expires_at = now() - interval '1 hour' WHERE token = '${t}'`); }
    catch (e) { upd = String(e.stderr ?? e.message).trim().split("\n")[0]; }
    valueCheck("99 đặt expires_at về quá khứ ở CSDL test", upd === "ok", upd);
    const [xT, xG] = [await T.call_("GET", `/verify/share/${tkT}`), await G.call_("GET", `/verify/share/${tkG}`)];
    compare("99 GET /verify/share/{token} sau HẾT HẠN → 410 cùng mã ở cả hai", xT, xG);
    valueCheck("99 GET share hết hạn: đúng 410 (không phải 404/200) ở cả hai", xT.status === 410 && xG.status === 410, `TS=${xT.status} GO=${xG.status}`);
    valueCheck("99 GET share hết hạn (410) có Cache-Control no-store ở cả hai", /no-store/i.test(xT.cc) && /no-store/i.test(xG.cc), `TS="${xT.cc}" GO="${xG.cc}"`);
  }
  }

  // --- Cap lai (C3): 1 giao dich nguyen tu ---
  const reBody = async (S, holderActor, { vcType = 1, by = S, txHash = fakeTx } = {}) => {
    const who = { ...by.iss, token: by.iss[S.tok] }; // token cua `by` tren DUNG backend dang goi (S)
    const idx = await freeIndices(S.call_, who, 1);
    const b = buildBatch(S.base, who, holderActor, idx, { vcType, fields: { "vnu:replaces": S.b.vcIds[0] } });
    return { body: { txHash, root: b.root, vcType, item: b.items[0] }, b };
  };
  const reCheck = (r) => { const x = structuredClone(r.body); delete x.txHash; return x; };
  const rT = await reBody(T, T.h1), rG = await reBody(G, G.h1);
  await both("POST /issuer/credentials/{vcId}/reissue/check — hợp lệ → 200", "POST",
    `/issuer/credentials/${enc(vcT[0])}/reissue/check`, reCheck(rT), T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[0])}/reissue/check`, reCheck(rG), G.iss.tokenGO);
  const r2T = await reBody(T, T.h1, { vcType: 2 }), r2G = await reBody(G, G.h1, { vcType: 2 });
  await both("POST /issuer/credentials/{vcId}/reissue — khác loại → 400", "POST",
    `/issuer/credentials/${enc(vcT[0])}/reissue`, r2T.body, T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[0])}/reissue`, r2G.body, G.iss.tokenGO);
  // Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D4): phép "cấp lại sang ví mới khi ví cũ còn DID → 409" đã BỎ khỏi máy chủ
  // (máy chủ không còn biết ví cũ); chuyển sang trình duyệt issuer (hasActiveDid ví cũ), nên không còn phép đối chiếu ở đây.
  // Than phai HOP LE cho chinh issuer sap goi (phong bi + chu ky cua ho), neu khong se bi chan 400 truoc buoc quyen.
  const xT = await reBody(T, T.h1, { by: G }), xG = await reBody(G, G.h1, { by: T });
  await both("POST /issuer/credentials/{vcId}/reissue — issuer khác → 403", "POST",
    `/issuer/credentials/${enc(vcT[0])}/reissue`, xT.body, G.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[0])}/reissue`, xG.body, T.iss.tokenGO);
  const deadT = await reBody(T, T.h1), deadG = await reBody(G, G.h1);
  await both("POST /issuer/credentials/{vcId}/reissue — VC đã thu hồi → 409", "POST",
    `/issuer/credentials/${enc(vcT[3])}/reissue`, deadT.body, T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[3])}/reissue`, deadG.body, G.iss.tokenGO);
  await both("POST /issuer/credentials/{vcId}/reissue — kèm trường lạ → 400", "POST",
    `/issuer/credentials/${enc(vcT[0])}/reissue`, { ...rT.body, thua: 1 }, T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[0])}/reissue`, { ...rG.body, thua: 1 }, G.iss.tokenGO);
  await both("POST /issuer/credentials/{vcId}/reissue — cùng holder → 201", "POST",
    `/issuer/credentials/${enc(vcT[0])}/reissue`, rT.body, T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[0])}/reissue`, rG.body, G.iss.tokenGO);
  const oldT = (await call(TS, "GET", `/admin/credentials/${enc(vcT[0])}`, null, A.tokenTS)).data?.data;
  const oldG = (await call(GO, "GET", `/admin/credentials/${enc(vcG[0])}`, null, A.tokenGO)).data?.data;
  const st = (o, n) => `${o?.status}/${o?.status_reason}/${o?.replaced_by_vc_id === n}`;
  valueCheck("Cấp lại: VC cũ revoked/replaced/trỏ đúng VC mới ở cả hai",
    st(oldT, rT.b.vcIds[0]) === "revoked/replaced/true" && st(oldG, rG.b.vcIds[0]) === "revoked/replaced/true",
    `TS=${st(oldT, rT.b.vcIds[0])} GO=${st(oldG, rG.b.vcIds[0])}`);
  const newT = (await call(TS, "GET", `/admin/credentials/${enc(rT.b.vcIds[0])}`, null, A.tokenTS)).data?.data;
  const newG = (await call(GO, "GET", `/admin/credentials/${enc(rG.b.vcIds[0])}`, null, A.tokenGO)).data?.data;
  valueCheck("Cấp lại: VC mới active, replaces_vc_id trỏ VC cũ ở cả hai",
    newT?.status === "active" && newT?.replaces_vc_id === vcT[0] && newG?.status === "active" && newG?.replaces_vc_id === vcG[0],
    `TS=${newT?.status}/${newT?.replaces_vc_id === vcT[0]} GO=${newG?.status}/${newG?.replaces_vc_id === vcG[0]}`);
  await both("POST /issuer/credentials/{vcId}/reissue — cấp lại lần hai → 409", "POST",
    `/issuer/credentials/${enc(vcT[0])}/reissue`, (await reBody(T, T.h1)).body, T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[0])}/reissue`, (await reBody(G, G.h1)).body, G.iss.tokenGO);
  // Tuyen noi lien ket cua goi v1 (/replacement) da bo: hai ben phai cung 404.
  await both("POST /admin/credentials/{vcId}/replacement — tuyến v1 đã bỏ → 404", "POST",
    `/admin/credentials/${enc(vcT[2])}/replacement`, { newVcId: vcT[1], txHash: fakeTx }, A.tokenTS,
    `/admin/credentials/${enc(vcG[2])}/replacement`, { newVcId: vcG[1], txHash: fakeTx }, A.tokenGO);

  // --- 5b tu cap + held = 0 (GD4, D2/D4) ---
  const roleOf = (S, tok) => call(S === T ? TS : GO, "GET", `/admin/authority/role/${S.iss.address}`, null, tok);
  const [roT, roG] = [await roleOf(T, A.tokenTS), await roleOf(G, A.tokenGO)];
  compare("GET /admin/authority/role/{addr}", roT, roG);
  valueCheck("liveCredentials.held = 0 ở cả hai (GĐ4: máy chủ không biết người giữ)", roT.data?.data?.liveCredentials?.held === 0 && roG.data?.data?.liveCredentials?.held === 0,
    `TS=${JSON.stringify(roT.data?.data?.liveCredentials)} GO=${JSON.stringify(roG.data?.data?.liveCredentials)}`);

  // --- Tra cuu cong khai + so lieu ---
  await both("GET /lookup — mã VC", "GET", `/lookup?q=${enc(vcT[1])}`, null, null, `/lookup?q=${enc(vcG[1])}`, null, null);
  await both("GET /lookup — mã VC đã thu hồi", "GET", `/lookup?q=${enc(vcT[3])}`, null, null, `/lookup?q=${enc(vcG[3])}`, null, null);
  const lkT = (await call(TS, "GET", `/lookup?q=${enc(vcT[3])}`)).data?.data, lkG = (await call(GO, "GET", `/lookup?q=${enc(vcG[3])}`)).data?.data;
  valueCheck("/lookup mã VC: trạng thái revoked ở cả hai", lkT?.result?.status === "revoked" && lkG?.result?.status === "revoked", `TS=${lkT?.result?.status} GO=${lkG?.result?.status}`);
  const stT = await call(TS, "GET", "/stats"), stG = await call(GO, "GET", "/stats");
  compare("GET /stats sau khi cấp lô", stT, stG);
  valueCheck("/stats: credentials/batches là số, nguồn db-index ở cả hai",
    [stT, stG].every((r) => typeof r.data?.data?.credentials === "number" && typeof r.data?.data?.batches === "number"
      && r.data.data.credentialsSource === "db-index" && r.data.data.batchesSource === "db-index"),
    `TS=${stT.data?.data?.credentials}/${stT.data?.data?.batches} GO=${stG.data?.data?.credentials}/${stG.data?.data?.batches}`);
  await both("GET /issuer/stats", "GET", "/issuer/stats", null, T.iss.tokenTS, "/issuer/stats", null, G.iss.tokenGO);

  // --- P4.2: chuyen vi ---
  const mig = (S, extra = {}) => ({ oldAddress: S.h1.address, newAddress: S.h2.address, note: "Doi chieu CCCD", ...extra });
  await both("POST /admin/identity-migrations — ví cũ còn DID → 409", "POST",
    "/admin/identity-migrations", mig(T), A.tokenTS, "/admin/identity-migrations", mig(G), A.tokenGO);
  await both("POST /admin/identity-migrations — kèm trường lạ → 400", "POST",
    "/admin/identity-migrations", mig(T, { thua: 1 }), A.tokenTS, "/admin/identity-migrations", mig(G, { thua: 1 }), A.tokenGO);
  await both("POST /admin/dids/{addr}/status — khoá DID ví cũ (mất khoá)", "POST",
    `/admin/dids/${T.h1.address}/status`, didStatus("suspended", "Mat khoa"), A.tokenTS,
    `/admin/dids/${G.h1.address}/status`, didStatus("suspended", "Mat khoa"), A.tokenGO);
  await both("POST /admin/identity-migrations — hợp lệ → 201", "POST",
    "/admin/identity-migrations", mig(T), A.tokenTS, "/admin/identity-migrations", mig(G), A.tokenGO);
  await both("POST /admin/identity-migrations — ghi lần hai → 409", "POST",
    "/admin/identity-migrations", mig(T), A.tokenTS, "/admin/identity-migrations", mig(G), A.tokenGO);
  await both("GET /admin/identity-migrations/{addr}", "GET",
    `/admin/identity-migrations/${T.h1.address}`, null, A.tokenTS, `/admin/identity-migrations/${G.h1.address}`, null, A.tokenGO);
  await both("GET /issuer/holders/{addr}/migration — issuer đã cấp", "GET",
    `/issuer/holders/${T.h1.address}/migration`, null, T.iss.tokenTS, `/issuer/holders/${G.h1.address}/migration`, null, G.iss.tokenGO);
  // Đặc tả đổi ở GĐ4 (D4): không còn chặn theo "đã cấp cho ví đó" (máy chủ không biết); chỉ cần issuer đang hoạt động
  // trên chuỗi, và mỗi lần tra ghi audit `holder.migration.lookup`.
  await both("GET /issuer/holders/{addr}/migration — issuer khác (đang hoạt động) → cùng kết quả ở cả hai", "GET",
    `/issuer/holders/${T.h1.address}/migration`, null, G.iss.tokenTS, `/issuer/holders/${G.h1.address}/migration`, null, T.iss.tokenGO);
  await both("GET /issuer/holders/{addr}/migration — vai trò holder → 403", "GET",
    `/issuer/holders/${T.h1.address}/migration`, null, holder.tokenTS, `/issuer/holders/${G.h1.address}/migration`, null, holder.tokenGO);
  const auditHas = async (base, tok, target) => ((await call(base, "GET", "/admin/audit?limit=100", null, tok)).data?.data ?? [])
    .some((r) => r.action === "holder.migration.lookup" && r.target === target);
  valueCheck("Tra liên kết chuyển ví ghi audit holder.migration.lookup ở cả hai",
    await auditHas(TS, A.tokenTS, T.h1.address) && await auditHas(GO, A.tokenGO, G.h1.address), "xem /admin/audit");
  // Cap lai sang vi moi khi vi cu da khoa: dieu kien doi holder (D4) duoc thoa → 201.
  const mvT = await reBody(T, T.h2), mvG = await reBody(G, G.h2);
  await both("POST /issuer/credentials/{vcId}/reissue — sang ví mới sau khi khoá DID cũ → 201", "POST",
    `/issuer/credentials/${enc(vcT[1])}/reissue`, mvT.body, T.iss.tokenTS,
    `/issuer/credentials/${enc(vcG[1])}/reissue`, mvG.body, G.iss.tokenGO);

  // --- P4.1: tu khoa DID ---
  const self = (status, extra = {}) => ({ status, txHash: fakeTx, ...extra });
  await both("POST /did/self-status — trạng thái lạ → 400", "POST",
    "/did/self-status", self("revoked"), T.h2.tokenTS, "/did/self-status", self("revoked"), G.h2.tokenGO);
  await both("POST /did/self-status — mở khi chưa khoá → 409", "POST",
    "/did/self-status", self("active"), T.h2.tokenTS, "/did/self-status", self("active"), G.h2.tokenGO);
  await both("POST /did/self-status — tự khoá → 200", "POST",
    "/did/self-status", self("suspended"), T.h2.tokenTS, "/did/self-status", self("suspended"), G.h2.tokenGO);
  await both("POST /did/self-status — khoá lần hai → 409", "POST",
    "/did/self-status", self("suspended"), T.h2.tokenTS, "/did/self-status", self("suspended"), G.h2.tokenGO);
  await both("POST /did/self-status — tự mở → 200", "POST",
    "/did/self-status", self("active"), T.h2.tokenTS, "/did/self-status", self("active"), G.h2.tokenGO);
  await both("POST /did/self-status — chưa có DID → 404", "POST",
    "/did/self-status", self("suspended"), holder.tokenTS, "/did/self-status", self("suspended"), holder.tokenGO);

  // --- GD5 / E3: chuoi bam audit_log phai GIONG HET o hai backend (bat bien #5: tuan tu hoa tat dinh + SHA3-256) ---
  // Ghi XEN KE: TS, Go, TS, Go, TS (moi hanh dong sinh mot hang audit `holder.migration.lookup`); hang sau noi vao row_hash cua hang truoc,
  // nen neu hai backend bam khac nhau thi chuoi gay ngay o cho doi backend. Roi verify o CA HAI -> ok:true, cung checked.
  // Loi SQL (vd. cot prev_hash chua co) khong duoc lam sap ca bo doi chieu: tra chuoi rong de cac phep kiem bao LECH dung cho.
  const dbq = (q) => { try { return execFileSync("docker", ["exec", "-i", "vnu_trust_postgres", "psql", "-U", process.env.DB_USER ?? "vnu_trust",
    "-d", process.env.DB_NAME ?? "vnu_trust_test", "-v", "ON_ERROR_STOP=1", "-Atc", q], { stdio: ["ignore", "pipe", "pipe"] }).toString().trim(); }
    catch (e) { console.log("    (SQL loi: " + String(e.stderr ?? e.message).trim().split("\n")[0] + ")"); return ""; } };
  if ((process.env.DB_NAME ?? "vnu_trust_test") === "vnu_trust") throw new Error("tu choi doi CSDL dev");
  // Hanh dong lap lai duoc va LUON sinh audit: issuer tra lien ket chuyen vi (`holder.migration.lookup`, D4) -- /did/save
  // khong dung duoc vi lan ghi thu hai cho cung DID tra 409.
  const lookup = (base, S, tok) => call(base, "GET", `/issuer/holders/${S.h1.address}/migration`, null, S.iss[tok]);
  const markId = Number(dbq("SELECT coalesce(max(id),0) FROM audit_log"));
  const interleave = [];
  for (const [base, S, tok] of [[TS, T, "tokenTS"], [GO, G, "tokenGO"], [TS, T, "tokenTS"], [GO, G, "tokenGO"], [TS, T, "tokenTS"]]) {
    interleave.push((await lookup(base, S, tok)).status);
  }
  valueCheck("GD5 E3: 5 lần tra liên kết chuyển ví (ghi audit) xen kẽ TS/Go/TS/Go/TS đều 200 (tiền đề của phép đối chiếu băm)", interleave.every((s) => s === 200), `status=${interleave}`);
  const chainRows = dbq(`SELECT id||'|'||coalesce(prev_hash,'NULL')||'|'||coalesce(row_hash,'NULL') FROM audit_log WHERE id > ${markId} ORDER BY id`).split("\n").filter(Boolean).map((l) => l.split("|"));
  valueCheck("GD5 E3: các hàng xen kẽ có row_hash 0x+64hex và prev_hash(n) == row_hash(n-1) dù do hai backend ghi",
    chainRows.length >= 5 && chainRows.every(([, p, r]) => /^0x[0-9a-f]{64}$/.test(p) && /^0x[0-9a-f]{64}$/.test(r)) && chainRows.slice(1).every((x, i) => x[1] === chainRows[i][2]),
    `so hang=${chainRows.length}`);
  const [avT, avG] = await both("GET /admin/audit/verify — sau khi ghi xen kẽ", "GET", "/admin/audit/verify", null, A.tokenTS, "/admin/audit/verify", null, A.tokenGO);
  valueCheck("GD5 E3: verify ở TS và ở Go cùng ok:true, brokenAt:null, cùng checked (hai backend băm giống hệt)",
    [avT, avG].every((r) => r.status === 200 && r.data?.data?.ok === true && r.data.data.brokenAt === null)
      && avT.data?.data?.checked === avG.data?.data?.checked && avT.data.data.checked >= chainRows.length,
    `TS=${JSON.stringify(avT.data?.data ?? avT.data)} GO=${JSON.stringify(avG.data?.data ?? avG.data)}`);
  await both("GET /admin/audit/verify — vai trò holder → 403", "GET", "/admin/audit/verify", null, holder.tokenTS, "/admin/audit/verify", null, holder.tokenGO);
  await both("GET /admin/reconcile (offline) → 409 cùng mã ở cả hai", "GET", "/admin/reconcile", null, A.tokenTS, "/admin/reconcile", null, A.tokenGO);
  const [rcT, rcG] = [await call(TS, "GET", "/admin/reconcile", null, A.tokenTS), await call(GO, "GET", "/admin/reconcile", null, A.tokenGO)];
  valueCheck("GD5 E2: offline reconcile -> 409 + cùng thông điệp 'Đối soát cần chế độ on-chain' ở cả hai",
    [rcT, rcG].every((r) => r.status === 409 && /Đối soát cần chế độ on-chain/.test(r.data?.error ?? "")) && rcT.data?.error === rcG.data?.error,
    `TS=${rcT.status} ${rcT.data?.error} | GO=${rcG.status} ${rcG.data?.error}`);
} else {
  console.log("  (bỏ qua: mục L ghi thật nên chỉ chạy ở chế độ VERIFY_ONCHAIN=false)");
}

console.log("\n=== M. DESIGN_ROLE_UNIFY (30/11/2026): mot kieu dang ky (S1), nhan / email (H2), quyen tuyen (S3) ===");
// Cac ca duoi day kiem GIA TRI tuyet doi (khong chi TS == Go): tren ma truoc khi thong nhat vai tro, ca hai ben cung
// sai o nhieu ca nen "KHOP" don thuan se danh lua. Moi ben dung tai khoan RIENG (bai hoc #7).
{
  const newKey = () => { const priv = ed25519.utils.randomPrivateKey(), pub = ed25519.getPublicKey(priv);
    return { priv, pub, address: hex(sha3_256(new Uint8Array([...pub, 0x00]))) }; };
  const msgOf = (r) => (typeof r.data === "object" ? r.data?.error : r.data) ?? "";
  // want: ma mong doi; re: mau thong diep (bat buoc khi 400, de dung dung BUOC dang kiem -- bai hoc #2)
  const expectBoth = async (name, mk, want, re) => {
    const out = [];
    for (const base of [TS, GO]) { const k = newKey(); out.push(await call(base, "POST", "/entities/register", mk(k))); }
    const ok = out.every((r) => r.status === want && (!re || re.test(msgOf(r))));
    rows.push({ name, ok });
    console.log(`  ${ok ? "KHỚP" : "LỆCH"}  ${name}  → mong ${want}${re ? " " + re : ""}; TS=${out[0].status} "${msgOf(out[0]).slice(0, 80)}" | GO=${out[1].status} "${msgOf(out[1]).slice(0, 80)}"`);
    return out;
  };
  const base0 = (k) => ({ address: k.address, publicKeyHex: hex(k.pub), did: `did:vnu:${k.address}`, label: "Tai khoan doi chieu" });
  const DIDMSG = /DID phải đúng dạng did:vnu:/;

  // S1 -- dang ky
  const [s1T, s1G] = await expectBoth("S1 đăng ký không role, DID did:vnu:<địa chỉ> → 201", base0, 201);
  valueCheck("S1 hai backend trả vai trò holder và cùng hình dạng", s1T.data?.data?.role === "holder" && s1G.data?.data?.role === "holder" && shape(s1T.data?.data) === shape(s1G.data?.data), `TS=${s1T.data?.data?.role} GO=${s1G.data?.data?.role}`);
  await expectBoth("S1 DID có đoạn giữa did:vnu:holder:<địa chỉ> → 400 DID phải đúng dạng", (k) => ({ ...base0(k), did: `did:vnu:holder:${k.address}` }), 400, DIDMSG);
  await expectBoth("S1 gửi trường role (hợp lệ cũ) → 400 trường lạ", (k) => ({ ...base0(k), role: "holder" }), 400, /unknown field "role"|Unrecognized key.*role/i);
  await expectBoth("S1 gửi role admin kèm DID mới → 400 trường lạ", (k) => ({ ...base0(k), role: "admin" }), 400, /unknown field "role"|Unrecognized key.*role/i);
  await expectBoth("S1 DID chữ hoa → 400 DID", (k) => ({ ...base0(k), did: `did:vnu:0x${k.address.slice(2).toUpperCase()}` }), 400, /DID/i);
  await expectBoth("S1 DID địa chỉ khác → 400 DID phải đúng dạng", (k) => ({ ...base0(k), did: `did:vnu:${newKey().address}` }), 400, DIDMSG);
  await expectBoth("S1 DID địa chỉ ngắn → 400 DID", (k) => ({ ...base0(k), did: `did:vnu:0x${k.address.slice(3)}` }), 400, /DID/i); // bỏ 1 chữ số đầu => luôn ngắn hơn (replace(/^0+/) chỉ ngắn khi địa chỉ có số 0 đầu: ca không tất định)
  await expectBoth("S1 không còn ca cấm root: gửi role root → 400 trường lạ (không phải ca cấm riêng)", (k) => ({ ...base0(k), role: "root", did: `did:vnu:${k.address}` }), 400, /unknown field "role"|Unrecognized key.*role/i);
  // Dang ky trung dia chi / DID van la 409
  { const k = newKey(); const a = await call(TS, "POST", "/entities/register", base0(k)); const b = await call(GO, "POST", "/entities/register", base0(k));
    valueCheck("S1 đăng ký lại cùng địa chỉ (TS rồi GO) → 201 rồi 409 cùng thông điệp", a.status === 201 && b.status === 409 && /đã được đăng ký/.test(msgOf(b)), `TS=${a.status} GO=${b.status} "${msgOf(b)}"`); }

  // H2 -- nhan va email (dang ky kieu moi; moi ben dung tai khoan rieng).
  const labelCase = async (name, label, want, re, extra = {}) => {
    const out = [];
    for (const base of [TS, GO]) {
      const k = newKey();
      out.push(await call(base, "POST", "/entities/register", { ...base0(k), label, ...extra }));
    }
    const ok = out.every((r) => r.status === want && (!re || re.test(msgOf(r))));
    rows.push({ name, ok });
    console.log(`  ${ok ? "KHỚP" : "LỆCH"}  ${name}  → mong ${want}${re ? " " + re : ""}; TS=${out[0].status} "${msgOf(out[0]).slice(0, 70)}" | GO=${out[1].status} "${msgOf(out[1]).slice(0, 70)}"`);
  };
  await labelCase("H2 nhãn ' a' (trim còn 1 ký tự) → 400 label", " a", 400, /label/i);
  await labelCase("H2 nhãn 1 ký tự có dấu 'á' (2 byte, 1 ký tự) → 400 label", "á", 400, /label/i);
  await labelCase("H2 nhãn 'ab' → 201", "ab", 201);
  await labelCase("H2 nhãn '  ab  ' (trim còn 2) → 201", "  ab  ", 201);
  await labelCase("H2 nhãn 120 ký tự 'á' (240 byte) → 201 (đếm ký tự, không đếm byte)", "á".repeat(120), 201);
  await labelCase("H2 nhãn 121 ký tự 'a' → 400 label", "a".repeat(121), 400, /label/i);
  await labelCase("H2 email sai định dạng → 400 email", "Co email sai", 400, /email/i, { email: "khong-phai-email" });
  await labelCase("H2 email hợp lệ → 201", "Co email dung", 201, null, { email: "nguoi.dung@vnu.edu.vn" });

  // S3 -- quyen tuyen. Offline: vai tro lay tu CSDL, nen gieo vai tro bang SQL vao CSDL KIEM THU (khong bao gio vnu_trust).
  if (live) console.log("  (bỏ qua S3: gieo vai trò bằng SQL chỉ có nghĩa ở chế độ offline; online vai trò lấy từ chuỗi)");
  else {
    const seeded = async (role, label) => {
      const k = newKey();
      const r = await call(TS, "POST", "/entities/register", { ...base0(k), label });
      if (r.status !== 201) throw new Error(`đăng ký ${role} lỗi: ${JSON.stringify(r.data)}`);
      if (role !== "holder") seedRole(k.address, role);
      const lg = async (base) => { const ch = await call(base, "POST", "/auth/challenge", { address: k.address });
        const vf = await call(base, "POST", "/auth/verify", { address: k.address, nonce: ch.data.data.nonce, signature: hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message), k.priv)) });
        return vf.data?.data?.token; };
      return { role, tokenTS: await lg(TS), tokenGO: await lg(GO) };
    };
    const who = {};
    for (const role of ["holder", "issuer", "admin", "root"]) who[role] = await seeded(role, `Tai khoan S3 ${role}`);
    const want200 = async (name, method, path, body, w) => {
      const a = await call(TS, method, path, body, w.tokenTS), b = await call(GO, method, path, body, w.tokenGO);
      const ok = a.status === 200 && b.status === 200 && shape(a.data?.data) === shape(b.data?.data);
      rows.push({ name, ok });
      console.log(`  ${ok ? "KHỚP" : "LỆCH"}  ${name}  → mong 200; TS=${a.status} "${msgOf(a).slice(0, 60)}" | GO=${b.status} "${msgOf(b).slice(0, 60)}"`);
    };
    for (const role of ["issuer", "admin", "root"]) {
      await want200(`S3 ${role} gọi GET /holder/shares → 200`, "GET", "/holder/shares", null, who[role]);
      await want200(`S3 ${role} gọi GET /holder/presentations → 200`, "GET", "/holder/presentations", null, who[role]);
    }
    await want200("S3 holder gọi GET /holder/shares → 200 (không đổi)", "GET", "/holder/shares", null, who.holder);
    await want200("S3 holder gọi GET /verify/history → 200", "GET", "/verify/history", null, who.holder);
    await want200("S3 issuer gọi GET /verify/history → 200", "GET", "/verify/history", null, who.issuer);
    await want200("S3 admin gọi GET /verify/history → 200 (không đổi)", "GET", "/verify/history", null, who.admin);
    { const a = await call(TS, "POST", "/verify/share/khong-ton-tai-gi-ca/record", { vp: { id: "x" } }, who.holder.tokenTS);
      const b = await call(GO, "POST", "/verify/share/khong-ton-tai-gi-ca/record", { vp: { id: "x" } }, who.holder.tokenGO);
      const ok = a.status !== 403 && b.status !== 403 && a.status === b.status;
      rows.push({ name: "S3 holder gọi POST /verify/share/{token}/record → không bị 403 vì vai trò, cùng mã ở hai backend", ok });
      console.log(`  ${ok ? "KHỚP" : "LỆCH"}  S3 holder POST /verify/share/{token}/record  → không 403; TS=${a.status} "${msgOf(a).slice(0, 60)}" | GO=${b.status} "${msgOf(b).slice(0, 60)}"`); }
    // Nguoc lai: tuyen admin van chan holder va issuer (S3 "con lai giu nguyen")
    for (const role of ["holder", "issuer"]) {
      const a = await call(TS, "GET", "/admin/audit", null, who[role].tokenTS), b = await call(GO, "GET", "/admin/audit", null, who[role].tokenGO);
      const ok = a.status === 403 && b.status === 403;
      rows.push({ name: `S3 ${role} vẫn bị chặn ở GET /admin/audit → 403`, ok });
      console.log(`  ${ok ? "KHỚP" : "LỆCH"}  S3 ${role} vẫn bị chặn ở /admin/audit  → TS=${a.status} GO=${b.status}`);
    }
  }
}

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} KHỚP` +
  (failed.length ? `  — ${failed.length} LỆCH:\n  ${failed.map((f) => f.name).join("\n  ")}` : "  — hai backend tương đương"));
process.exit(failed.length ? 1 : 0);
