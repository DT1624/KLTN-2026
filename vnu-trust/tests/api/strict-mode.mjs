// Chứng minh chế độ offline (VERIFY_ONCHAIN=false) là TUỲ CHỌN và không làm
// hỏng tính chất an toàn cốt lõi. Chạy một tiến trình riêng ở chế độ nghiêm ngặt:
//   VERIFY_ONCHAIN=true PORT=4097 (cd ../backend-go && ./run.sh) &
//   API_BASE=http://localhost:4097/api node api/strict-mode.mjs
import { ed25519 } from "@noble/curves/ed25519";
import { didDoc } from "../lib/did-doc.mjs";
import { sha3_256 } from "@noble/hashes/sha3";
import { randomUUID, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import pg from "pg";
const API = process.env.API_BASE ?? "http://localhost:4097/api";
const hex = (b) => "0x" + Array.from(b).map(x => x.toString(16).padStart(2,"0")).join("");
const call = async (m,p,b,t) => { const r = await fetch(API+p,{method:m,headers:{...(b?{"content-type":"application/json"}:{}),...(t?{authorization:"Bearer "+t}:{})},body:b?JSON.stringify(b):undefined}); return {status:r.status, data: await r.json().catch(()=>null)}; };
const canon = (v) => v===null||typeof v!=="object"?JSON.stringify(v):Array.isArray(v)?"["+v.map(canon).join(",")+"]":"{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canon(v[k])).join(",")+"}";
const sha3 = (v) => hex(sha3_256(new TextEncoder().encode(typeof v==="string"?v:canon(v))));

const priv = ed25519.utils.randomPrivateKey(), pub = ed25519.getPublicKey(priv);
const address = hex(sha3_256(new Uint8Array([...pub,0x00]))), did = `did:vnu:${address}`;
await call("POST","/entities/register",{address,publicKeyHex:hex(pub),did,label:"Kiem thu nghiem ngat"});
const ch = await call("POST","/auth/challenge",{address});
const vf = await call("POST","/auth/verify",{address,nonce:ch.data.data.nonce,signature:hex(ed25519.sign(new TextEncoder().encode(ch.data.data.message),priv))});
const tok = vf.data.data.token;

const doc = didDoc(did, pub);
const pin = await call("POST","/ipfs/pin",{json:doc,name:"d"},tok);
const fakeTx = "0x"+createHash("sha256").update(randomUUID()).digest("hex");
const save = await call("POST","/did/save",{did,documentCid:pin.data.data.cid,documentHash:sha3(doc),docJson:doc,txHash:fakeTx},tok);
const ok1 = save.status === 400 && /giao dịch/i.test(save.data?.error ?? "");
console.log(`  ${ok1?"PASS":"FAIL"}  VERIFY_ONCHAIN=true: /did/save với txHash bịa bị từ chối  → HTTP ${save.status} "${save.data?.error}"`);

// Biến môi trường thắng .env, để dev.sh trỏ được sang CSDL kiểm thử riêng.
const fileEnv = Object.fromEntries(readFileSync(new URL("../../backend-go/.env", import.meta.url), "utf8").split("\n")
  .filter((l) => l.includes("=") && !l.trim().startsWith("#")).map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()]));
const env = { ...fileEnv, ...process.env };
const db = new pg.Client({ host: env.DB_HOST, port: Number(env.DB_PORT), database: env.DB_NAME, user: env.DB_USER, password: env.DB_PASSWORD });
await db.connect();

// Tạo một tài khoản holder. `forceRole` mô phỏng chỉ mục CSDL lệch chuỗi (ví dụ
// quyền bị thu hồi ngoài ứng dụng): rào phía sau vẫn phải chặn.
async function account(label, forceRole) {
  const p = ed25519.utils.randomPrivateKey(), k = ed25519.getPublicKey(p);
  const a = hex(sha3_256(new Uint8Array([...k,0x00])));
  await call("POST","/entities/register",{address:a,publicKeyHex:hex(k),did:`did:vnu:${a}`,label});
  const c = await call("POST","/auth/challenge",{address:a});
  const v = await call("POST","/auth/verify",{address:a,nonce:c.data.data.nonce,signature:hex(ed25519.sign(new TextEncoder().encode(c.data.data.message),p))});
  // Đặc tả đổi (DESIGN_ROLE_UNIFY S2): đăng nhập tính lại vai trò theo chuỗi và ghi đè CSDL, nên "chỉ mục lệch" phải
  // được gieo SAU khi đăng nhập (JWT holder, CSDL ghi forceRole); requireRole đọc CSDL mỗi yêu cầu, rào chuỗi phải chặn tiếp.
  if (forceRole) await db.query("UPDATE entities SET role = $2 WHERE address = $1", [a, forceRole]);
  return v.data.data.token;
}

// (Ca cũ "đăng ký tự khai admin → 403 hỏi chuỗi" đã bỏ: đặc tả S1 không còn trường role; thay bằng T-F bên dưới.)

// === DESIGN_ROLE_UNIFY S1/S2 (30/11/2026), cung dang ky + dang nhap o che do NGHIEM NGAT ===
// S1: khong role, DID dung did:vnu:<dia chi>. S2: dia chi ngau nhien khong phai root/admin/issuer tren chuoi that => holder.
// (Neu fullnode loi luc dang nhap thi van la holder theo S2 -- phep nay dung duoc ca khi mang chap chon.)
const mkNew = () => { const p = ed25519.utils.randomPrivateKey(), k = ed25519.getPublicKey(p); const a = hex(sha3_256(new Uint8Array([...k,0x00]))); return { p, k, a }; };
const nw = mkNew();
const rNew = await call("POST","/entities/register",{address:nw.a,publicKeyHex:hex(nw.k),did:`did:vnu:${nw.a}`,label:"Nghiem ngat kieu moi"});
const okF1 = rNew.status === 201 && rNew.data?.data?.role === "holder";
console.log(`  ${okF1?"PASS":"FAIL"}  T-F VERIFY_ONCHAIN=true: đăng ký không role, DID did:vnu:<địa chỉ> → 201 holder, không hỏi chuỗi  → HTTP ${rNew.status} "${rNew.data?.error ?? rNew.data?.data?.role}"`);
const nwBad = mkNew();
const rMid = await call("POST","/entities/register",{address:nwBad.a,publicKeyHex:hex(nwBad.k),did:`did:vnu:holder:${nwBad.a}`,label:"DID co doan giua"});
const okF2 = rMid.status === 400 && /DID phải đúng dạng did:vnu:/.test(rMid.data?.error ?? "");
console.log(`  ${okF2?"PASS":"FAIL"}  T-F VERIFY_ONCHAIN=true: DID did:vnu:holder:<địa chỉ> → 400 "DID phải đúng dạng"  → HTTP ${rMid.status} "${rMid.data?.error}"`);
const rRole = await call("POST","/entities/register",{address:nwBad.a,publicKeyHex:hex(nwBad.k),did:`did:vnu:${nwBad.a}`,role:"admin",label:"Tu khai admin kieu moi"});
const okF3 = rRole.status === 400 && /unknown field "role"|Unrecognized key.*role/i.test(rRole.data?.error ?? "");
console.log(`  ${okF3?"PASS":"FAIL"}  T-F VERIFY_ONCHAIN=true: gửi trường role → 400 trường lạ (không còn ca 403 hỏi chuỗi)  → HTTP ${rRole.status} "${rRole.data?.error}"`);
const chN = await call("POST","/auth/challenge",{address:nw.a});
const vfN = await call("POST","/auth/verify",{address:nw.a,nonce:chN.data?.data?.nonce,signature:hex(ed25519.sign(new TextEncoder().encode(chN.data?.data?.message ?? ""),nw.p))});
const okF4 = vfN.status === 200 && vfN.data?.data?.entity?.role === "holder";
console.log(`  ${okF4?"PASS":"FAIL"}  T-F VERIFY_ONCHAIN=true: địa chỉ ngẫu nhiên không có quyền trên chuỗi → đăng nhập 200, role holder  → HTTP ${vfN.status} "${vfN.data?.data?.entity?.role ?? vfN.data?.error}"`);
const admN = vfN.data?.data?.token ? await call("GET","/admin/audit",null,vfN.data.data.token) : { status: 0, data: null };
const okF5 = admN.status === 403;
console.log(`  ${okF5?"PASS":"FAIL"}  T-F VERIFY_ONCHAIN=true: tài khoản mới gọi tuyến admin → 403  → HTTP ${admN.status} "${admN.data?.error}"`);

const tok2 = await account("Chi muc lech issuer", "issuer");
// Goi v2: than cap lo la {txHash, root, vcType, items[]} (khong con onChainVcId / ipfsCid). Than hop le
// ve cau truc, de cho thay 403 den tu rao QUYEN ISSUER tren chuoi (requireOnChainRole chay truoc khi
// doc than), khong phai tu loi zod 400.
// Đặc tả đổi ở GĐ4 (DESIGN_HOLDER_CUSTODY D2): item bỏ holderDid/holderAddress, thêm inboxTag + ackHash.
const leaf = sha3("y");
const v2Body = { txHash: fakeTx, root: leaf, vcType: 1, items: [{ vcId: `urn:uuid:${randomUUID()}`, statusIndex: 5,
  contentHash: leaf, proofValue: "z".repeat(32), merkleProof: [], envelope: {}, inboxTag: "0x" + "1".repeat(32), ackHash: leaf, issuedAt: new Date().toISOString(), expiresAt: null }] };
// v3: cap lo 2 buoc -- quyen issuer tren chuoi chan CA hai tuyen (buoc 1 neo lo, buoc 2 tai phong bi) truoc khi doc than.
const anchorV3 = { txHash: fakeTx(), root: leaf, vcType: 1, start: 5, count: 1 };
const issue = await call("POST","/issuer/batches",anchorV3,tok2);
const ok2 = issue.status === 403 && /issuer/i.test(issue.data?.error ?? "");
console.log(`  ${ok2?"PASS":"FAIL"}  VERIFY_ONCHAIN=true: chỉ mục ghi issuer nhưng chuỗi không công nhận → 403 (cấp lô v3, bước 1)  → HTTP ${issue.status} "${issue.data?.error}"`);
const upItems = await call("POST",`/issuer/batches/${leaf}/items`,{ items: v2Body.items },tok2);
const ok2a = upItems.status === 403 && /issuer/i.test(upItems.data?.error ?? "");
console.log(`  ${ok2a?"PASS":"FAIL"}  VERIFY_ONCHAIN=true: chỉ mục ghi issuer nhưng chuỗi không công nhận → 403 (cấp lô v3, bước 2 tải phong bì)  → HTTP ${upItems.status} "${upItems.data?.error}"`);
// Cung than do, nhung la tuyen cap lai: cung rao quyen issuer.
const reissue = await call("POST","/issuer/credentials/urn:uuid:bat-ky-0000/reissue",{ txHash: fakeTx, root: leaf, vcType: 1, item: v2Body.items[0] },tok2);
const ok2b = reissue.status === 403 && /issuer/i.test(reissue.data?.error ?? "");
console.log(`  ${ok2b?"PASS":"FAIL"}  VERIFY_ONCHAIN=true: chỉ mục ghi issuer nhưng chuỗi không công nhận → 403 (cấp lại v2)  → HTTP ${reissue.status} "${reissue.data?.error}"`);
// Rao "giao dich bia bi tu choi o buoc verifyTransaction" cua tuyen cap lo chi do duoc voi mot issuer THAT
// dang hoat dong tren chuoi, tuc can goi v2 da publish va mot tai khoan issuer da duoc cap quyen. Chua co:
// khong tinh la PASS. Duoc kiem day du voi fullnode gia o tx-binding.mjs ("a-noevent", "a-root", V2...).
console.log("  SKIP  cấp lô với txHash bịa tới bước verifyTransaction: cần issuer THẬT trên chuỗi — kiểm trên chuỗi thật ở eval/live/ (3 ca âm tính: txHash bịa / giao dịch lô khác / giao dịch sai hàm); fullnode giả ở tx-binding.mjs; không tính PASS ở đây");

// === Tuyến quản trị quyền: vai trò trong CSDL KHÔNG được biến thành quyền thật ===
const tok3 = await account("Chi muc lech admin", "admin");

// V1 (13/11/2026): chỉ mục ghi "admin" nhưng chuỗi không công nhận — ví dụ quyền
// bị thu hồi NGOÀI ứng dụng — thì kể cả tuyến CHỈ ĐỌC cũng phải chặn. Phép kiểm cũ
// ở đây kỳ vọng `/admin/audit` trả 200 cho đúng tài khoản này làm tiền đề, tức là
// khẳng định chính lỗ hổng: admin chỉ có trong CSDL đọc được nhật ký và toàn văn
// văn bằng của mọi người. Thu hồi trong chỉ mục vẫn có hiệu lực ngay (requireRole
// đọc CSDL mỗi yêu cầu) — nay thêm cả thu hồi trên chuỗi.
const tok7 = await account("Admin chi trong chi muc", "admin");
const audit7 = await call("GET","/admin/audit",null,tok7);
const vc7 = await call("GET","/admin/credentials/urn:uuid:bat-ky",null,tok7);
const ok7 = [audit7, vc7].every((r) => r.status === 403 && /chuỗi/i.test(r.data?.error ?? ""));
console.log(`  ${ok7?"PASS":"FAIL"}  V1: admin chỉ có trong chỉ mục KHÔNG đọc được nhật ký / toàn văn văn bằng  → audit ${audit7.status}, văn bằng ${vc7.status}`);
await db.end();

const grant = await call("POST","/admin/authority/admins",{address,txHash:fakeTx},tok3);
// Phải bị chặn vì chuỗi không công nhận — đọc cả thông điệp để chắc chắn dừng
// đúng chỗ. Từ V1 (13/11/2026) rào đầu tiên là "admin đang hoạt động trên chuỗi"
// áp cho MỌI tuyến admin, nên yêu cầu dừng ở đó, trước cả rào "chỉ root".
const ok3 = grant.status === 403 && /admin đang hoạt động trên chuỗi/i.test(grant.data?.error ?? "");
console.log(`  ${ok3?"PASS":"FAIL"}  VERIFY_ONCHAIN=true: admin trong chỉ mục KHÔNG cấp được quyền admin  → HTTP ${grant.status} "${grant.data?.error}"`);

const approve = await call("POST","/admin/authority/issuers",{address,vcTypeMask:1,expiresAt:0,txHash:fakeTx},tok3);
const ok4 = approve.status === 403 && /chuỗi/i.test(approve.data?.error ?? "");
console.log(`  ${ok4?"PASS":"FAIL"}  VERIFY_ONCHAIN=true: tự khai admin KHÔNG phê duyệt được issuer  → HTTP ${approve.status} "${approve.data?.error}"`);

const propose = await call("POST","/admin/authority/root/propose",{address,txHash:fakeTx},tok3);
const ok5 = propose.status === 403;
console.log(`  ${ok5?"PASS":"FAIL"}  VERIFY_ONCHAIN=true: tự khai admin KHÔNG đề cử được root  → HTTP ${propose.status}`);

// Nhận quyền root là tuyến KHÔNG chặn theo vai trò (người được đề cử lúc đó
// chưa phải root). Rào duy nhất là xác minh giao dịch — nên nó phải chặn ở đây.
const accept = await call("POST","/authority/root/accept",{txHash:fakeTx},tok3);
const ok6 = accept.status === 400 && /giao dịch/i.test(accept.data?.error ?? "");
console.log(`  ${ok6?"PASS":"FAIL"}  VERIFY_ONCHAIN=true: nhận quyền root bằng txHash bịa bị từ chối  → HTTP ${accept.status} "${accept.data?.error}"`);

const all = [ok1,ok2,ok2a,ok2b,ok3,ok4,ok5,ok6,ok7,okF1,okF2,okF3,okF4,okF5];
const passed = all.filter(Boolean).length;
console.log(`\n${passed}/${all.length} PASS` + (passed===all.length ? "  — chế độ nghiêm ngặt giữ nguyên mọi rào chắn" : "  — CÓ RÀO CHẮN BỊ THỦNG"));
process.exit(passed === all.length ? 0 : 1);
