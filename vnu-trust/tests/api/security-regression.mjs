// PROFILE: offline
// Kiểm thử hồi quy cho các phát hiện của đợt rà soát bảo mật (docs/SECURITY_REVIEW.md).
//   API_BASE=http://localhost:4010/api node api/security-regression.mjs
// Chạy được ở cả hai chế độ VERIFY_ONCHAIN. Mỗi phép gắn mã phát hiện tương ứng;
// phép "B8-…" là rào chắn trước đây không bộ kiểm thử nào bắt được khi bị phá.
import { Account } from "@aptos-labs/ts-sdk";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { fakeShareBlob } from "../lib/envelope.mjs";
import { issueBatch } from "../lib/batch-builder.mjs";
import { seedRole } from "../lib/seed.mjs";
import { didDoc } from "../lib/did-doc.mjs";
import { guardBases } from "../lib/guard.mjs";
guardBases(["API_BASE"]);

const API = process.env.API_BASE; // bat buoc dat ro (guardBases)
const results = [];
const check = (name, passed, detail = "") => {
  results.push({ name, passed });
  console.log(`${passed ? "  PASS" : "  FAIL"}  ${name}${detail ? "  → " + detail : ""}`);
};
const OFFLINE = await fetch(API + "/health").then((r) => r.json()).then((j) => j?.data?.verifyOnChain === false).catch(() => false);

async function call(method, path, body, token, raw) {
  const res = await fetch(API + path, {
    method,
    headers: { "content-type": "application/json", ...(token ? { authorization: "Bearer " + token } : {}) },
    body: raw ?? (body ? JSON.stringify(body) : undefined),
  });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text.slice(0, 200); }
  return { status: res.status, data };
}
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
const sha3 = (v) => "0x" + createHash("sha3-256").update(typeof v === "string" ? v : canonical(v)).digest("hex");
const fakeTx = () => "0x" + randomBytes(32).toString("hex");
const fakeCid = () => "b" + Array.from(randomBytes(58), (b) => "abcdefghijklmnopqrstuvwxyz234567"[b % 32]).join("");
const errOf = (r) => (typeof r.data === "object" ? r.data?.error : r.data) ?? "";

function newAccount() {
  const acct = Account.generate();
  return { acct, address: acct.accountAddress.toStringLong(), pub: acct.publicKey.toString() };
}
async function login(a, address = a.address) {
  const ch = await call("POST", "/auth/challenge", { address });
  if (ch.status !== 200) return { status: ch.status };
  const signature = a.acct.sign(new TextEncoder().encode(ch.data.data.message)).toString();
  const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.data.nonce, signature });
  return { status: vf.status, token: vf.data?.data?.token, nonce: ch.data.data.nonce, signature };
}
async function actor(role, label = "Kiểm thử bảo mật") {
  const a = newAccount();
  // DESIGN_ROLE_UNIFY S1: đăng ký luôn là holder, không gửi role, DID = did:vnu:<địa chỉ>. Vai trò offline gieo vào CSDL test.
  const r = await call("POST", "/entities/register", { address: a.address, publicKeyHex: a.pub, did: `did:vnu:${a.address}`, label });
  if (r.status !== 201) throw new Error(`đăng ký ${role} lỗi ${r.status}: ${errOf(r)}`);
  if (role !== "holder") seedRole(a.address, role);
  return { ...a, did: `did:vnu:${a.address}`, token: (await login(a)).token };
}

console.log("\n=== S-01. Địa chỉ phải gắn với khoá công khai, và ở dạng chuẩn ===");
{
  const victim = newAccount(), atk = newAccount();
  const r = await call("POST", "/entities/register", { address: victim.address, publicKeyHex: atk.pub, did: `did:vnu:${victim.address}`, label: "Kẻ mạo danh" });
  check("S-01 đăng ký địa chỉ người khác bằng khoá của mình → 400", r.status === 400, `${r.status} ${errOf(r)}`);
  const short = "0x" + victim.address.slice(2).replace(/^0+/, "").slice(0, 63) ;
  const s = newAccount();
  const trimmed = "0x" + s.address.slice(3); // bỏ một chữ số đầu: dạng rút gọn hoặc địa chỉ khác
  const r2 = await call("POST", "/entities/register", { address: trimmed, publicKeyHex: s.pub, did: `did:vnu:${trimmed}`, label: "Rút gọn" });
  check("S-01 địa chỉ rút gọn/không khớp khoá → 400", r2.status === 400, `${r2.status}`);
  const up = newAccount();
  const upper = "0x" + up.address.slice(2).toUpperCase();
  const r3 = await call("POST", "/entities/register", { address: upper, publicKeyHex: up.pub, did: `did:vnu:${up.address}`, label: "Chữ hoa" });
  check("S-01 địa chỉ chữ hoa được chuẩn hoá về chữ thường → 201", r3.status === 201 && r3.data?.data?.address === up.address, `${r3.status} ${r3.data?.data?.address ?? errOf(r3)}`);
  void short;
}

console.log("\n=== B8. Rào chắn trước đây không có test bắt ===");
const issuer = await actor("issuer"), issuer2 = await actor("issuer"), holder = await actor("holder"), other = await actor("holder");
const admin = await actor("admin");
{
  // nonce của B dùng cho A
  const ch = await call("POST", "/auth/challenge", { address: holder.address });
  const msgForOther = ch.data.data.message.replace(holder.address, other.address);
  const sig = other.acct.sign(new TextEncoder().encode(msgForOther)).toString();
  const r = await call("POST", "/auth/verify", { address: other.address, nonce: ch.data.data.nonce, signature: sig });
  check("B8-T2 nonce của địa chỉ khác bị từ chối", r.status === 401, `${r.status}`);

  const r2 = await call("POST", "/entities/register", { ...(() => { const a = newAccount(); return { address: a.address, publicKeyHex: a.pub }; })(), did: `did:vnu:${holder.address}`, label: "DID người khác" });
  check("B8-T12 DID không bám theo địa chỉ ví → 400", r2.status === 400, `${r2.status}`);
}

// P3: nội dung văn bằng chỉ nằm trong phong bì mã hoá; `envelope` cho phép thử phong bì sai để kiểm rào
// cấu trúc của máy chủ. Gói v2: mỗi lần cấp là một lô 1 văn bằng (gốc Merkle + chữ ký thật + chỉ số trạng
// thái ngẫu nhiên do máy chủ gợi ý); `overrides` ghi đè trường cấp lô ở mức thân (vd. txHash, vcType).
async function issue(by, to, extraSubject = {}, overrides = {}, envelope = null) {
  by.sign ??= (m) => by.acct.sign(new TextEncoder().encode(m)).toString();
  const { b, r } = await issueBatch(call, API, by, to, 1, {
    fields: extraSubject,
    mut: (body) => {
      if (envelope) body.items[0].envelope = envelope(sha3(body.items[0].vcId), body.items[0].envelope);
      Object.assign(body, overrides);
    },
  });
  return { vcId: b.vcIds[0], vcJson: b.docs[0], seal: b.seals[0], r };
}
if (OFFLINE) {
  // ĐỔI ĐẶC TẢ (P3, 13/11/2026): phép cũ "B8-T10 hash nội dung VC sai → 400" khẳng định
  // máy chủ tính lại hash từ vcJson. Máy chủ không còn thấy bản rõ nên phép đó đã bỏ có
  // chủ ý; rào thay thế phía máy chủ là cấu trúc phong bì (hai phép dưới), phía ví là
  // checkCredential (frontend/tests/vc-crypto-check.ts), phía xác minh là bước 7.
  const { r: noIssuer } = await issue(issuer, holder, {}, {}, (_h, env) => ({ ...env, recipients: [env.recipients[0], { ...env.recipients[1], kid: other.address }] }));
  check("B8-T10 (P3) phong bì không có issuer là người nhận → 400",
    noIssuer.status === 400 && errOf(noIssuer).includes("issuer không nằm"), `${noIssuer.status} ${errOf(noIssuer)}`);
  const { r: stuffed } = await issue(issuer, holder, {}, {}, (_h, env) => ({ ...env, credentialSubject: { "vnu:studentId": "SV-NHET-KEM" } }));
  check("B8-T10b (P3) phong bì nhét kèm bản rõ (trường lạ) → 400",
    stuffed.status === 400 && errOf(stuffed).includes("chỉ được có các trường"), `${stuffed.status} ${errOf(stuffed)}`);
  const { vcId, seal, r } = await issue(issuer, holder);
  check("(chuẩn bị) cấp VC cho holder", r.status === 201, `${r.status} ${errOf(r)}`);
  const v = encodeURIComponent(vcId);
  // ĐẶC TẢ ĐỔI Ở GĐ4 (DESIGN_HOLDER_CUSTODY D3/D6): tuyến holder đọc VC theo tài khoản đã bỏ; hộp thư công khai,
  // quyền đọc = biết thẻ (ngẫu nhiên 128 bit), quyền ack = biết ackSecret. B8-T3 thành hai phép bên dưới.
  const wrongTag = "0x" + "ab".repeat(16);
  // Đặc tả đổi 03/12/2026 (A1): GET /inbox/{tag} bỏ. Thẻ sai nay là status not_found trong open-batch (HTTP 200);
  // biết thẻ mà thiếu ackSecret đúng thì forbidden và KHÔNG lộ phong bì/meta.
  const t3a0 = await call("POST", "/inbox/open-batch", { items: [{ tag: wrongTag, ackSecret: seal.ackSecret }] }, other.token);
  check("B8-T3a (GĐ4/A1) thẻ hộp thư sai → open-batch status not_found", t3a0.status === 200 && t3a0.data?.data?.items?.[0]?.status === "not_found", `${t3a0.status} ${JSON.stringify(t3a0.data).slice(0, 120)}`);
  const t3a1 = await call("POST", "/inbox/open-batch", { items: [{ tag: seal.inboxTag, ackSecret: "0x" + "cd".repeat(32) }] }, other.token);
  check("B8-T3a2 (A1) biết thẻ nhưng sai ackSecret → forbidden, không lộ envelope/meta/contentHash",
    t3a1.status === 200 && t3a1.data?.data?.items?.[0]?.status === "forbidden" && !/envelope|meta|contentHash/.test(JSON.stringify(t3a1.data?.data?.items?.[0])), `${t3a1.status} ${JSON.stringify(t3a1.data).slice(0, 160)}`);
  const t3a2 = await call("GET", `/inbox/${seal.inboxTag}`, null, other.token);
  check("B8-T3a3 (A1) tuyến GET /inbox/{tag} đã bỏ → 404 'Không có tuyến', không lộ meta", t3a2.status === 404 && /Không có tuyến/.test(errOf(t3a2)) && !/contentHash/.test(JSON.stringify(t3a2.data)), `${t3a2.status} ${errOf(t3a2)}`);
  const t3b = await call("POST", `/inbox/${seal.inboxTag}/ack`, { ackSecret: "0x" + "cd".repeat(32), keep: false }, other.token);
  check("B8-T3b (GĐ4) ack sai bí mật → 403 'Bí mật xác nhận không đúng'", t3b.status === 403 && /Bí mật xác nhận không đúng/.test(errOf(t3b)), `${t3b.status} ${errOf(t3b)}`);
  const t3c = await call("POST", `/inbox/${seal.inboxTag}/ack`, { ackSecret: seal.ackSecret, keep: false });
  check("B8-T3c (GĐ4) ack đúng bí mật (không cần đăng nhập) → 200", t3c.status === 200, `${t3c.status} ${errOf(t3c)}`);
  check("B8-T11 issuer khác đọc VC → 403", (await call("GET", `/issuer/credentials/${v}`, null, issuer2.token)).status === 403);
  const t4 = await call("POST", `/issuer/credentials/${v}/suspend`, { reasonCode: 2, txHash: fakeTx() }, issuer2.token);
  check("B8-T4 issuer khác tạm ngưng VC → 403", t4.status === 403, `${t4.status}`);
  const s = await call("POST", `/issuer/credentials/${v}/suspend`, { reasonCode: 2, txHash: fakeTx() }, issuer.token);
  const t5 = await call("POST", `/admin/credentials/${v}/reinstate`, { reasonCode: 7, txHash: fakeTx() }, issuer.token);
  check("B8-T5 issuer tự kích hoạt lại VC → 403", s.status === 200 && t5.status === 403, `${s.status}/${t5.status}`);

  // ĐỔI CÁCH KIỂM (P3): trước đây S-05 dựa vào việc máy chủ tính lại hash vcJson lúc
  // cấp — bước đó đã bỏ, nên S-05 sẽ lặng lẽ không kiểm gì. Nay máy chủ băm bản rõ ở
  // BƯỚC XÁC MINH: hash bản trình bày (bước 2) và hash văn bằng (bước 7) do máy chủ tính
  // phải khớp hash JavaScript tính — đúng bất biến #5.
  console.log("\n=== S-05. Tuần tự hoá tất định giống JavaScript ở cả hai bản (qua bước xác minh) ===");
  for (const [label, extra] of [["dấu &", { faculty: "Kinh tế & QTKD" }], ["dấu < >", { note: "a<b>c" }],
    ["số thực", { gpa: 3.75, big: 1234567.5, tiny: 1e-7 }], ["khoá ngoài BMP", { "😀": 1, "！": 2 }]]) {
    const { vcId: id, vcJson, r: x } = await issue(issuer, holder, extra);
    const vp = { type: ["VerifiablePresentation"], holder: holder.did, verifiableCredential: [vcJson] };
    // GD3 (C4): than chia se mang `blob`, khong con ghim IPFS.
    const pres = await call("POST", "/holder/presentations", {
      vpId: "urn:uuid:" + randomUUID(), blob: fakeShareBlob(),
      vpHash: sha3(vp), proofValue: holder.acct.sign(new TextEncoder().encode(canonical(vp))).toString(),
    }, holder.token);
    const rep = (await call("POST", `/verify/share/${pres.data?.data?.share?.token}`, { vp })).data?.data;
    const ok = (n) => rep?.checks?.find((c) => c.name === n)?.passed === true;
    check(`S-05 ${label}: máy chủ băm bản trình bày và văn bằng khớp JavaScript`,
      x.status === 201 && ok("Toàn vẹn nội dung VP") && ok("Nội dung văn bằng khớp bản neo trên chuỗi"),
      `${x.status} ${errOf(x)} ${pres.status} ${errOf(pres)}`);
  }
} else {
  console.log("  (bỏ qua nhóm cấp VC — chế độ nghiêm ngặt cần giao dịch thật)");
}

console.log("\n=== S-03 / P-05. Dữ liệu cá nhân trên tuyến công khai ===");
{
  // Dac ta doi (137.5 #6A): kho ghim khong con nhan VC dang ro -> 400 ngay luc ghim (manh hon viec chi che o gateway).
  const pinned = await call("POST", "/ipfs/pin", { json: { credentialSubject: { "vnu:studentId": "SV-REVIEW-01" } }, name: "vc" }, holder.token);
  check("S-03 ghim VC dạng rõ bị từ chối 400 'Chỉ ghim DID Document hoặc chứng thư uỷ quyền'",
    pinned.status === 400 && errOf(pinned) === "Chỉ ghim DID Document hoặc chứng thư uỷ quyền", `${pinned.status} ${errOf(pinned)}`);
  const lk = await call("GET", `/lookup?q=${fakeCid()}`);
  check("S-03 tra CID không có không lộ nội dung", lk.status === 200 && !JSON.stringify(lk.data).includes("SV-REVIEW-01"), `${lk.status}`);
  const pub = await call("GET", `/entities/by-address/${holder.address}`);
  check("P-05 hồ sơ công khai không lộ label", pub.status === 200 && pub.data?.data?.label === null && pub.data?.data?.did === holder.did, `${pub.status} label=${JSON.stringify(pub.data?.data?.label)}`);
}

console.log("\n=== S-07. Giới hạn dung lượng ghim ===");
{
  const big = await call("POST", "/ipfs/pin", { json: { x: "a".repeat(300 * 1024) }, name: "lon" }, holder.token);
  check("S-07 ghim 300KB → 413", big.status === 413, `${big.status}`);
  const ok = await call("POST", "/ipfs/pin", { json: { "@context": ["https://www.w3.org/ns/did/v1"], id: holder.did, x: "a".repeat(10 * 1024) }, name: "nho" }, holder.token);
  check("S-07 ghim 10KB vẫn được", ok.status === 201, `${ok.status}`);
}

console.log("\n=== L-xx. Đầu vào xấu trả 4xx, không 5xx ===");
{
  const bad = await call("POST", "/auth/challenge", null, null, "{hỏng");
  check("L-02 JSON hỏng → 400", bad.status === 400, `${bad.status} ${errOf(bad)}`);
  const huge = await call("POST", "/auth/challenge", null, null, JSON.stringify({ address: "0x" + "a".repeat(3 * 1024 * 1024) }));
  check("L-02 thân > 2MB → 413", huge.status === 413, `${huge.status}`);
  const a = newAccount();
  const nul = await call("POST", "/entities/register", { address: a.address, publicKeyHex: a.pub, did: `did:vnu:${a.address}`, label: "ab\u0000cd" });
  check("L-03 null byte trong chuỗi → 400", nul.status === 400, `${nul.status}`);
  const st = await call("GET", `/issuer/credentials?status=khong-hop-le`, null, issuer.token);
  check("L-05 ?status không hợp lệ → 400 (cả hai bản)", st.status === 400, `${st.status}`);
  const lim = await call("GET", `/admin/audit?limit=100000`, null, admin.token);
  check("L-05 limit vượt trần → 400 (cả hai bản)", lim.status === 400, `${lim.status}`);
}

console.log("\n=== L-01. JWT chỉ nhận HS256 ===");
{
  // Phải ký HS512 bằng ĐÚNG khoá thì phép này mới chứng minh được việc ghim thuật
  // toán — chữ ký sai thì đằng nào cũng bị từ chối. Khoá đọc cục bộ, không in ra.
  const { createHmac } = await import("node:crypto");
  const { readFileSync } = await import("node:fs");
  let secret = process.env.JWT_SECRET;
  try { secret ??= readFileSync(new URL("../../backend-go/.env", import.meta.url), "utf8").match(/^JWT_SECRET=(.*)$/m)?.[1]?.trim(); } catch { /* không có .env */ }
  if (!secret) {
    console.log("  (bỏ qua — không đọc được JWT_SECRET)");
  } else {
    const [, p] = holder.token.split(".");
    const h512 = Buffer.from(JSON.stringify({ alg: "HS512", typ: "JWT" })).toString("base64url");
    const forged = `${h512}.${p}.${createHmac("sha512", secret).update(`${h512}.${p}`).digest("base64url")}`;
    const r = await call("GET", "/auth/me", null, forged);
    check("L-01 token HS512 ký đúng khoá vẫn bị từ chối", r.status === 401, `${r.status}`);
    check("L-01 token HS256 hợp lệ vẫn dùng được", (await call("GET", "/auth/me", null, holder.token)).status === 200);
  }
}

console.log("\n=== T-G. Đăng ký không tự lên admin/issuer/root được (DESIGN_ROLE_UNIFY S1/S2) ===");
{
  // Tiền đề (S1): thân không còn trường `role`; gửi role (kể cả admin/issuer/root) là 400 trường lạ.
  // Trên mã cũ ca này ĐỎ vì đăng ký tự khai role admin ở chế độ offline thành công (201) — đúng lỗ hổng cần đóng.
  for (const role of ["admin", "issuer", "root"]) {
    const a = newAccount();
    const r = await call("POST", "/entities/register", { address: a.address, publicKeyHex: a.pub, did: `did:vnu:${a.address}`, role, label: "Tu khai " + role });
    check(`T-G đăng ký kèm role "${role}" → 400 trường lạ (không phải 201)`, r.status === 400 && /unknown field "role"|Unrecognized key.*role/i.test(errOf(r)), `${r.status} ${errOf(r)}`);
  }
  // Cũ vẫn dùng DID có đoạn giữa + role admin: cũng không được tạo ra tài khoản admin
  {
    const a = newAccount();
    const r = await call("POST", "/entities/register", { address: a.address, publicKeyHex: a.pub, did: `did:vnu:admin:${a.address}`, role: "admin", label: "Tu khai admin cu" });
    check("T-G đăng ký kiểu cũ (did:vnu:admin:… + role admin) → 400, không tạo tài khoản admin", r.status === 400, `${r.status} ${errOf(r)}`);
    const l = await login(a);
    check("T-G sau ca trên, địa chỉ đó KHÔNG đăng nhập được (chưa có tài khoản)", !l.token, `${l.status}`);
  }
  // Đăng ký đúng kiểu mới ⇒ holder; tuyến admin/issuer 403 vì VAI TRÒ
  const a = newAccount();
  const reg = await call("POST", "/entities/register", { address: a.address, publicKeyHex: a.pub, did: `did:vnu:${a.address}`, label: "Tai khoan thuong" });
  check("T-G đăng ký không role → 201, role holder", reg.status === 201 && reg.data?.data?.role === "holder", `${reg.status} ${errOf(reg)} role=${reg.data?.data?.role}`);
  const lg = await login(a);
  const who = lg.token ? await call("GET", "/auth/me", null, lg.token) : null;
  check("T-G đăng nhập ⇒ vai trò holder", lg.status === 200 && who?.data?.data?.entity?.role === "holder", `${lg.status} ${who?.data?.data?.entity?.role}`);
  // Doi dac ta v3: tuyen admin kiem kind `staff` tren chuoi (get_identity), khong con doi entities.role => thong diep la
  // "Dia chi nay khong phai admin dang hoat dong hay thanh vien hoi dong tren chuoi"; tuyen issuer van "Yeu cau vai tro: issuer".
  const ROLE_MSG = { admin: /^Địa chỉ này không phải admin đang hoạt động hay thành viên hội đồng trên chuỗi$/, issuer: /^Yêu cầu vai trò: issuer$/ };
  for (const [path, tag] of [["/admin/audit", "admin"], ["/admin/overview", "admin"], ["/issuer/stats", "issuer"]]) {
    const r = lg.token ? await call("GET", path, null, lg.token) : { status: 0, data: "không có token (đăng ký/đăng nhập lỗi)" };
    check(`T-G tài khoản mới gọi GET ${path} → 403 vì vai trò ${tag}`, r.status === 403 && ROLE_MSG[tag].test(errOf(r)), `${r.status} ${errOf(r)}`);
  }
}

// ====================================================================================================================
// Ca chuyen tu tests/api/e2e.mjs (da xoa 23/12/2026: trung full-flow.mjs, chi con cac ca duoi day KHONG bo kiem nao khac giu).
// Moi ca ung voi mot dot bien trong tests/mutation/core.py (kind go; muc goc o tests/mutation/engine/backend.py, ten G-mig-*): go rao thi ca do DO.
// Gia tri ky vong lay tu ma Go (handlers/auth.go, services/store.go, auth/jwt.go, handlers/lookup.go, handlers/did.go,
// httpx/validate.go) va doi chieu voi chay that.
// ====================================================================================================================
console.log("\n=== M-AUTH. Challenge dùng một lần; chữ ký phải đúng khoá; JWT bị sửa bị từ chối ===");
{
  const a = await actor("holder", "Chuyen tu e2e: dang nhap");
  // (1) challenge dung mot lan: nonce + chu ky da dung de dang nhap thanh cong, gui lai y nguyen => 401 (chong phat lai).
  const l = await login(a);
  const replay = await call("POST", "/auth/verify", { address: a.address, nonce: l.nonce, signature: l.signature });
  check("M-AUTH-1 phát lại nonce+chữ ký đã dùng → 401 'Challenge không tồn tại, đã dùng hoặc đã hết hạn'",
    l.status === 200 && replay.status === 401 && errOf(replay) === "Challenge không tồn tại, đã dùng hoặc đã hết hạn", `${l.status}/${replay.status} ${errOf(replay)}`);
  // (2) chu ky tu KHOA KHAC cho dung nonce => 401 'Chữ ký không hợp lệ' (nonce con nguyen, chi sai khoa).
  const ch = await call("POST", "/auth/challenge", { address: a.address });
  const intruder = Account.generate();
  const badSig = intruder.sign(new TextEncoder().encode(ch.data.data.message)).toString();
  const bad = await call("POST", "/auth/verify", { address: a.address, nonce: ch.data.data.nonce, signature: badSig });
  check("M-AUTH-2 chữ ký từ khoá khác (đúng nonce) → 401 'Chữ ký không hợp lệ'", bad.status === 401 && errOf(bad) === "Chữ ký không hợp lệ", `${bad.status} ${errOf(bad)}`);
  // (3) JWT bi sua 4 ky tu cuoi (chu ky HMAC): token goc dung duoc (doi chung), token sua => 401 'Token không hợp lệ hoặc đã hết hạn'.
  const okTok = await call("GET", "/holder/shares", null, a.token);
  const tampered = await call("GET", "/holder/shares", null, a.token.slice(0, -4) + (a.token.endsWith("aaaa") ? "bbbb" : "aaaa"));
  check("M-AUTH-3 JWT đúng → 200; JWT bị sửa chữ ký → 401 'Token không hợp lệ hoặc đã hết hạn'",
    okTok.status === 200 && tampered.status === 401 && errOf(tampered) === "Token không hợp lệ hoặc đã hết hạn", `${okTok.status}/${tampered.status} ${errOf(tampered)}`);
}

console.log("\n=== M-DID. /did/save: DID phải là của chính tài khoản; CID không rỗng ===");
{
  const a = await actor("holder", "Chuyen tu e2e: did");
  const other = newAccount();
  const doc = didDoc(a.did, a.acct.publicKey.toUint8Array());
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did-doc" }, a.token);
  const cid = pin.data?.data?.cid;
  const save = (o) => call("POST", "/did/save", { did: a.did, documentCid: cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx(), ...o }, a.token);
  const r1 = await save({ did: `did:vnu:${other.address}` });
  check("M-DID-1 DID đúng dạng nhưng của người khác → 400 'DID không khớp với tài khoản đang đăng nhập'",
    pin.status === 201 && r1.status === 400 && errOf(r1) === "DID không khớp với tài khoản đang đăng nhập", `${pin.status}/${r1.status} ${errOf(r1)}`);
  const r2 = await save({ documentCid: "" });
  check("M-DID-2 documentCid rỗng → 400 'documentCid: CID không được rỗng'", r2.status === 400 && errOf(r2) === "documentCid: CID không được rỗng", `${r2.status} ${errOf(r2)}`);
  const r3 = await save({});
  check("M-DID-3 (đối chứng) cùng thân nhưng đúng DID + CID → 201", r3.status === 201, `${r3.status} ${errOf(r3)}`);
}

console.log("\n=== M-LOOKUP. Tra cứu công khai: địa chỉ ví có DID; định danh lạ → 400; /stats ===");
{
  const a = await actor("holder", "Chuyen tu e2e: tra cuu");
  const doc = didDoc(a.did, a.acct.publicKey.toUint8Array());
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: "did-doc" }, a.token);
  const sv = await call("POST", "/did/save", { did: a.did, documentCid: pin.data?.data?.cid, documentHash: sha3(doc), docJson: doc, txHash: fakeTx() }, a.token);
  const byAddr = await call("GET", `/lookup?q=${encodeURIComponent(a.address)}`);
  check("M-LOOKUP-1 tra địa chỉ ví đã có DID → 200 kind=address, trả đúng DID đã ghi",
    sv.status === 201 && byAddr.status === 200 && byAddr.data?.data?.kind === "address" && JSON.stringify(byAddr.data?.data?.result ?? {}).includes(a.did),
    `${sv.status}/${byAddr.status} kind=${byAddr.data?.data?.kind} ${JSON.stringify(byAddr.data).slice(0, 120)}`);
  const unk = await call("GET", "/lookup?q=khong-hop-le-gi-ca");
  check("M-LOOKUP-2 định danh không nhận diện được → 400 'Không nhận diện được định danh — hãy nhập DID, địa chỉ ví, CID hoặc mã VC'",
    unk.status === 400 && errOf(unk) === "Không nhận diện được định danh — hãy nhập DID, địa chỉ ví, CID hoặc mã VC", `${unk.status} ${errOf(unk)}`);
  const st = await call("GET", "/stats");
  check("M-LOOKUP-3 GET /stats công khai → 200, số DID là số nguyên ≥ 1 (đã ghi DID ở trên)",
    st.status === 200 && Number.isInteger(st.data?.data?.dids) && st.data.data.dids >= 1, `${st.status} dids=${st.data?.data?.dids}`);
}

const failed = results.filter((r) => !r.passed);
console.log(`\n${results.length - failed.length}/${results.length} PASS  — ${failed.length ? failed.length + " FAIL: " + failed.map((f) => f.name).join("; ") : "tất cả đạt"}`);
process.exit(failed.length ? 1 : 0);
