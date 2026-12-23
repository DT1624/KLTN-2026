// PROFILE: strict-fake
// ORDER: 2
// BAN KY CUA DANH SACH TRANG THAI (12/12/2026): POST/GET /issuer/status-list/signed va GET /status/{issuer}/{purpose}.
//
//   cd tests && MOCK_PORT=4099 API_BASE=http://localhost:4096/api node api/status-signed.mjs
//
// Backend chay VERIFY_ONCHAIN=true, CHAIN_FULLNODE=http://localhost:4099/v1 (nhu tx-binding.mjs; hai bo chay lan luot). Fullnode gia
// la tests/fakes/fake-chain-v3.mjs (CO TRANG THAI, goi v3): quyen cap bang cap bang giao dich THAT (approve_issuer / revoke_issuer
// do root ky), dai bit tao bang anchor_batch (cap lo theo dai) roi revoke_one / suspend_one cua chinh don vi; dem so loi goi moi view.
// Tai lieu duoc ky bang cai dat doc lap (tests/lib/batch-builder.mjs, GZIP cua Node); ket qua doc lai bang bo kiem ben ngoai
// (tests/lib/external-status-verifier.mjs: chi thu vien mat ma, chi dung tai lieu + khoa cong khai).
//   A  quyen goi          B  tu choi re, KHONG cham chuoi       C  doi chieu chuoi (bit lech, mat quyen, chuoi loi)
//   D  phuc vu ban ky     E  thu hoi moi sau khi ky             F  het han, doi khoa, hai muc dich doc lap
import { Account } from "@aptos-labs/ts-sdk";
import { gzipSync } from "node:zlib";
import { readFileSync } from "node:fs";
import { guardBases } from "../lib/guard.mjs";
import { diSign } from "../lib/batch-builder.mjs";
import { startFakeChain, hexOf, norm, REAL_PKG } from "../fakes/fake-chain-v3.mjs";
import { randomBytes } from "node:crypto";
import { expandList, readStatus } from "../lib/external-status-verifier.mjs";
guardBases(["API_BASE"]);

const BASE = process.env.API_BASE;
const PORT = Number(process.env.MOCK_PORT ?? 4099);
const CONTRACT = (process.env.TEST_CONTRACT_ADDRESS ?? REAL_PKG).toLowerCase(); // trung voi CONTRACT_ADDRESS ma scripts/test.sh dat cho dich vu
const BYTES = 16384, DAY = 86_400_000;

let total = 0, failed = 0;
const check = (name, ok, detail = "") => {
  total++; if (!ok) failed++;
  console.log(`${ok ? "  PASS" : "  FAIL"}  ${name}${detail ? "  -> " + detail : ""}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- fullnode gia (v3) ----------
const ROOT = "0x1";
const chain = await startFakeChain({ port: PORT, contract: CONTRACT, root: ROOT });
const calls = () => [...chain.state.calls.values()].reduce((a, b) => a + b, 0);
const hex32 = () => "0x" + randomBytes(32).toString("hex");
const cidHex = () => hexOf("b" + "a".repeat(58));
const regDid = (address) => chain.tx(address, "did_registry::register_did", [hexOf(`did:vnu:${norm(address)}`), cidHex(), hex32()]);
const approve = (address) => chain.tx(ROOT, "authority::approve_issuer", [address, "1", "0x", "0x", "0"]);
const revokeRole = (address) => chain.tx(ROOT, "authority::revoke_issuer", [address, 0]);
// Dai bit that: anchor_batch(root, loai 1, bat dau 0, 600 chi so) tao danh sach, roi revoke_one/suspend_one cua chinh don vi.
const anchorRange = (address) => chain.tx(address, "vc_anchor::anchor_batch", [hex32(), "1", "0", "600"]);
const setBit = (address, purpose, idx) => chain.tx(address, purpose === 0 ? "status_list::revoke_one" : "status_list::suspend_one", [address, String(idx), 0]);
const bitsOnChain = (address, purpose) => { const l = chain.world.lists.get(norm(address)); const set = purpose === 0 ? l?.revoked : l?.suspended; return set ?? new Set(); };
const pack = (set) => { const b = Buffer.alloc(BYTES); for (const i of set) b[i >> 3] |= 0x80 >> (i & 7); return b; };

// ---------- goi API ----------
async function call(method, path, body, token) {
  const r = await fetch(BASE + path, {
    method, headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json();
  return { status: r.status, data: data?.data ?? data, error: data?.error ?? "" };
}
async function actor(issuer) {
  const acct = Account.generate();
  const address = acct.accountAddress.toStringLong(), did = `did:vnu:${address}`, pub = acct.publicKey.toString();
  regDid(address);                                   // DID tren chuoi (approve_issuer doi DID con hoat dong)
  if (issuer) { approve(address); anchorRange(address); }
  const reg = await call("POST", "/entities/register", { address, publicKeyHex: pub, did, label: "Kiem thu ban ky" });
  if (reg.status !== 201) throw new Error(`dang ky: ${reg.status} ${reg.error}`);
  return { address, did, pub, acct, token: await login(address, acct), signBytes: (b) => acct.sign(b).toUint8Array() };
}
async function login(address, acct) {
  const ch = await call("POST", "/auth/challenge", { address });
  const signature = acct.sign(new TextEncoder().encode(ch.data.message)).toString();
  const vf = await call("POST", "/auth/verify", { address, nonce: ch.data.nonce, signature, publicKeyHex: acct.publicKey.toString() });
  return vf.data.token;
}
const listUrl = (who, purpose) => `${BASE}/status/${who.address}/${purpose}`;
const enc = (buf) => "u" + gzipSync(buf).toString("base64url");
/** Tai lieu chua ky cho dai bit HIEN TAI tren chuoi gia; `edit` sua truoc khi ky. */
function build(who, purpose, { signer = who, edit, from = Date.now(), days = 14, raw } = {}) {
  const url = listUrl(who, purpose);
  const doc = {
    "@context": ["https://www.w3.org/ns/credentials/v2"], id: url, type: ["VerifiableCredential", "BitstringStatusListCredential"], issuer: who.did,
    validFrom: new Date(from).toISOString(), validUntil: new Date(from + days * DAY).toISOString(),
    credentialSubject: { id: `${url}#list`, type: "BitstringStatusList", statusPurpose: purpose, encodedList: enc(raw ?? pack(bitsOnChain(who.address, purpose === "revocation" ? 0 : 1))), ttl: 5000 },
  };
  edit?.(doc);
  return diSign(doc, who.did, "assertionMethod", signer.signBytes);
}
const post = (who, document) => call("POST", "/issuer/status-list/signed", { document }, who.token);
const getList = async (who, purpose) => (await fetch(listUrl(who, purpose))).json();
const stateOf = async (who, purpose) => (await call("GET", "/issuer/status-list/signed", null, who.token)).data.items.find((i) => i.purpose === purpose);
const outside = (who, purpose, doc, index) => {
  try { return readStatus({ doc, publicKeyHex: who.pub, entry: { statusPurpose: purpose, statusListIndex: String(index), statusListCredential: listUrl(who, purpose) } }); } catch (e) { return e.message; }
};
const rejects = async (name, who, document, status, want) => {
  const r = await post(who, document);
  check(name, r.status === status && r.error.includes(want), `${r.status} ${r.error}`);
};

try {
  const A = await actor(true), B = await actor(true), H = await actor(false);
  setBit(A.address, 0, 3); setBit(A.address, 0, 77);

  console.log("\n=== A. quyen goi ===");
  const good = build(A, "revocation");
  check("A1 khong dang nhap -> 401", (await post({}, good)).status === 401 && (await call("GET", "/issuer/status-list/signed")).status === 401);
  check("A2 nguoi hoc -> 403", (await post(H, good)).status === 403 && (await call("GET", "/issuer/status-list/signed", null, H.token)).status === 403);

  console.log("\n=== B. tu choi re, khong cham chuoi ===");
  const before = calls();
  check("B0 chua co ban ky: ca hai muc dich 'none'", (await stateOf(A, "revocation")).state === "none" && (await stateOf(A, "suspension")).state === "none");
  for (const [where, edit] of [
    ["cap cao nhat", (d) => { d.name = "x"; }], ["credentialSubject", (d) => { d.credentialSubject.statusSize = 1; }],
  ]) await rejects(`B1 truong la o ${where} -> 400`, A, build(A, "revocation", { edit }), 400, "unknown field");
  await rejects("B1 truong la trong proof -> 400", A, { ...good, proof: { ...good.proof, domain: "x" } }, 400, "unknown field");
  { const r = await call("POST", "/issuer/status-list/signed", { document: good, purpose: "revocation" }, A.token); check("B1 truong la o than yeu cau -> 400", r.status === 400 && r.error.includes("unknown field"), r.error); }
  await rejects("B2 chu ky cua nguoi khac -> 400", A, build(A, "revocation", { signer: B }), 400, "chữ ký không khớp nội dung");
  await rejects("B3 don vi B nop tai lieu cua A -> 400", B, good, 400, "issuer phải là DID của đơn vị đang đăng nhập");
  await rejects("B4 nhet bit sau khi ky -> 400", A, { ...good, credentialSubject: { ...good.credentialSubject, encodedList: enc(pack([])) } }, 400, "chữ ký không khớp nội dung");
  await rejects("B5 da het han -> 400", A, build(A, "revocation", { from: Date.now() - 15 * DAY }), 400, "Tài liệu đã hết hạn");
  await rejects("B6 ky o tuong lai 1 gio -> 400", A, build(A, "revocation", { from: Date.now() + 3_600_000 }), 400, "Thời điểm ký ở tương lai");
  await rejects("B7 han 31 ngay -> 400", A, build(A, "revocation", { days: 31 }), 400, "không quá 30 ngày");
  await rejects("B8 bom nen 15 MB -> 400", A, build(A, "revocation", { raw: Buffer.alloc(15 << 20) }), 400, "đúng 16384 byte");
  await rejects("B9 dai bit thieu mot byte -> 400", A, build(A, "revocation", { raw: Buffer.alloc(BYTES - 1) }), 400, "đúng 16384 byte");
  check("B10 moi ca tren KHONG goi chuoi", calls() === before, `${calls() - before} loi goi`);

  console.log("\n=== C. doi chieu chuoi ===");
  await rejects("C1 bit lech chuoi (giau chi so 3 da thu hoi) -> 409", A, build(A, "revocation", { raw: pack([77]) }), 409, "không khớp trạng thái hiện tại trên chuỗi");
  revokeRole(A.address);
  await rejects("C2 don vi da mat quyen tren chuoi (CSDL van ghi issuer) -> 403", A, good, 403, "quyền đã hết hiệu lực");
  approve(A.address); chain.state.failViews.add("get_status_list");
  { const r = await post(A, good); check("C3 chuoi khong tra loi -> 502, khong nhan", r.status === 502 && r.error.includes("Không đọc được danh sách trạng thái"), `${r.status} ${r.error}`); }
  chain.state.failViews.delete("get_status_list");
  check("C4 khong ca nao o tren duoc luu", (await stateOf(A, "revocation")).state === "none");

  console.log("\n=== D. phuc vu ban ky ===");
  const plain = await getList(A, "revocation");   // nap dem 5 giay bang ban khong ky
  check("D1 chua ky: ban khong ky nhu cu (khong proof, co vnu:chainAnchor)", !plain.proof && plain["vnu:chainAnchor"]?.source === "chain");
  { const r = await post(A, good); check("D2 ban ky dung duoc nhan -> 201, state current", r.status === 201 && r.data.state === "current" && r.data.validUntil === good.validUntil, `${r.status} ${r.error}`); }
  const served = await getList(A, "revocation");
  check("D3 GET tra ban ky NGAY, khong doi het dem 5 giay", served.proof?.proofValue === good.proof.proofValue);
  check("D4 ben ngoai kiem chu ky va doc dung bit (3, 77 = 1; 4, 76 = 0)", outside(A, "revocation", served, 3) === 1 && outside(A, "revocation", served, 77) === 1 && outside(A, "revocation", served, 4) === 0 && outside(A, "revocation", served, 76) === 0);
  check("D5 ban ky va ban khong ky cung dai bit du byte nen khac nhau", Buffer.compare(expandList(plain), expandList(served)) === 0 && plain.credentialSubject.encodedList !== served.credentialSubject.encodedList);
  check("D6 khong ky thi ben ngoai khong tin duoc", outside(A, "revocation", plain, 3) === "khong co proof");
  check("D7 muc dich con lai khong bi anh huong", (await stateOf(A, "suspension")).state === "none" && !(await getList(A, "suspension")).proof);
  {
    // v3: dem GET /status theo get_list_meta.version. Het dem 5 s ma version KHONG doi -> chi 1 lan get_list_meta, dung lai dai bit (0 lan get_status_list).
    await sleep(5200);
    const m0 = chain.state.calls.get("get_list_meta") ?? 0, b0 = chain.state.calls.get("get_status_list") ?? 0;
    for (let i = 0; i < 10; i++) await getList(A, "revocation");
    const nm = (chain.state.calls.get("get_list_meta") ?? 0) - m0, nb = (chain.state.calls.get("get_status_list") ?? 0) - b0;
    check("D8 10 luot GET lien tiep sau khi het dem: DUNG 1 lan get_list_meta, 0 lan doc dai bit (version khong doi)", nm === 1 && nb === 0, `meta=${nm} bits=${nb}`);
  }

  console.log("\n=== E. thu hoi moi sau khi ky ===");
  await getList(A, "revocation");
  const eBase = chain.state.calls.get("get_status_list") ?? 0;
  setBit(A.address, 0, 500);                  // giao dich thu hoi moi tren chuoi, khong bao dich vu
  const t0 = performance.now();
  check("E1 don vi cap thay NGAY ban ky da loi thoi", (await stateOf(A, "revocation")).state === "stale");
  let now; do { now = await getList(A, "revocation"); if (now.proof) await sleep(200); } while (now.proof && performance.now() - t0 < 9000);
  const took = performance.now() - t0;
  check("E2 ban ky cu khong che luot thu hoi moi qua 5 giay dem", !now.proof && took < 6000, `${Math.round(took)} ms`);
  check("E2b version doi -> doc lai dai bit 16 KB SAU thu hoi moi (delta get_status_list >= 1)", ((chain.state.calls.get("get_status_list") ?? 0) - eBase) >= 1);
  check("E3 ban khong ky mang bit thu hoi moi", (expandList(now)[500 >> 3] & (0x80 >> (500 & 7))) !== 0);
  await rejects("E4 nop lai ban ky cu (van con han) -> 409", A, good, 409, "không khớp trạng thái hiện tại trên chuỗi");
  { const r = await post(A, build(A, "revocation")); const d = await getList(A, "revocation"); check("E5 ky lai: GET tra ban ky moi, ben ngoai doc chi so 500 = 1", r.status === 201 && outside(A, "revocation", d, 500) === 1 && outside(A, "revocation", d, 3) === 1); }

  console.log("\n=== F. het han, doi khoa, mat quyen sau khi ky ===");
  {
    setBit(A.address, 1, 9);
    const until = Date.now() + 1500;    // 1,5 + 1,2 + dong ho lui toi da 1,25 giay van < 5 giay dem, khong thi F2 xanh vo nghia
    const r = await post(A, build(A, "suspension", { edit: (d) => { d.validUntil = new Date(until).toISOString(); } }));
    const d1 = await getList(A, "suspension");    // nap dem khi con han
    check("F1 danh sach tam ngung co ban ky rieng", r.status === 201 && outside(A, "suspension", d1, 9) === 1, `${r.status} ${r.error}`);
    // Han la gio tuong nen phai so bang Date.now(); cho du 1,2 giay vi dong ho WSL co the bi lui. Dem cua dich vu dung dong ho don dieu.
    while (Date.now() <= until + 1200) await sleep(100);
    const d2 = await getList(A, "suspension");    // van trong 5 giay dem
    check("F2 het han giua luc con dem: khong phuc vu ban ky het han", !d2.proof && (await stateOf(A, "suspension")).state === "expired");
  }
  {
    revokeRole(A.address);
    await rejects("F3 bi thu hoi quyen: khong ky lai duoc", A, build(A, "revocation"), 403, "quyền đã hết hiệu lực");
    check("F4 ban da ky van khop chuoi thi van dung that, van phuc vu", outside(A, "revocation", await getList(A, "revocation"), 500) === 1);
    approve(A.address);
  }
  {
    // Don vi doi khoa: ban ky bang khoa cu khong con kiem duoc bang khoa hien hanh -> khong phuc vu nua.
    const k1 = Account.generate();
    chain.tx(A.address, "key_history::rotate_key", [A.pub, k1.publicKey.toString(), "0x00", "0x00"]);   // doi khoa that tren chuoi gia
    await sleep(5300);                                             // het cua so dem get_identity 5 s cua dich vu
    A.token = await login(A.address, k1);
    check("F5 khoa don vi doi: ban ky cu thanh loi thoi", (await stateOf(A, "revocation")).state === "stale");
    await sleep(5200);
    check("F6 khoa don vi doi: GET roi ve ban khong ky", !(await getList(A, "revocation")).proof);
  }
} catch (e) {
  check("bo chay den het", false, e.stack);
}
await chain.close();
console.log(`\n${failed ? "FAIL" : "DAT"}: ${total - failed}/${total}`);
process.exit(failed ? 1 : 0);
