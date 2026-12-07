// Duyet LAI 2 don vi cap tren production (goi 0x9ef9) de co TEN qua chung thu phe duyet (VNUDelegationCredential),
// vi hai ban ghi hien tai duoc duyet khi chua co cid/hash ("0x"). approve_issuer khong ghi de duoc ban ghi con hieu luc,
// nen phai revoke_issuer roi approve_issuer (ban ghi moi, version + 1). Cung cach IssuersTab / demo-share.mjs.
//
//   cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/reapprove-names.mjs                  # chi doc + mo phong
//   cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/reapprove-names.mjs --go             # chay that (khong lui duoc)
//   ... --only 0x81d7...                 # chi mot don vi
//   ... --go --only-approve 0x81d7...    # chi buoc approve (khi revoke da len chuoi ma approve loi)
//
// Giao dich THAT, cong khai: moi don vi 2 giao dich (authority::revoke_issuer, authority::approve_issuer) + 1 lan ghim /ipfs/pin.
// Vi ky: "admin" trong $LIVE_HOME/wallets.json (0x633bf30e...). Khoa rieng khong bao gio duoc in.
// Luu y: giua revoke va approve don vi tam thoi KHONG con la issuer; neu approve loi phai chay lai --only-approve.
//
// TINH TRANG: tep nay DA CHAY tren production voi dang chung thu phang cu (khong chu ky). Chay lai se dung o rao
// "da co cid" (expected()). Doi sang dang VC 2.0 co chu ky tren production can revoke_issuer + approve_issuer
// (2 giao dich/don vi, cong khai, khong lui duoc) => PHAI HOI NGUOI DUNG truoc. Ma ben duoi da chuyen sang buildApprovalVc.

const PROD_PKG = "0x9ef94ab376feef233ee9cec61cfe2edbf6d338e0f7459021e45d5f57a93bb630";
process.env.CONTRACT_ADDRESS ??= PROD_PKG; // phai dat TRUOC khi nap config.mjs (doc env luc nap)
const L = await import("./lib.mjs");
const { CFG, MOD } = L;
const { buildApprovalVc } = await import("../../frontend/src/lib/approvalVc");

const ADMIN_ADDR = "0x633bf30e3715a79036c3911956d61f93f3a2cb9bd686fc81695cf97d3b0dd360";
const MASK = 7;
const ROLE_ACTIVE = 1;
const TARGETS = [
  { address: "0xfc89c324868734d19275cd19f4b2ae66bb82c0aa10560048e8d8b6c9b23afa56", name: "Trường Đại học Công nghệ, ĐHQGHN", code: "UET" },
  { address: "0x81d7c51805a88537cdf197c8bf50f0af3d9f95371b67092cf50ab6b241774eb5", name: "Trường Đại học Khoa học Tự nhiên, ĐHQGHN", code: "HUS" },
];
const REASON = "Duyet lai de ghi ten qua chung thu phe duyet";

const argv = process.argv.slice(2);
const GO = argv.includes("--go");
const argOf = (f) => { const i = argv.indexOf(f); if (i < 0) return null; const v = argv[i + 1]; if (!v || v.startsWith("--")) throw new Error(`${f} can mot dia chi`); return L.normAddr(v); };
const ONLY = argOf("--only");
const ONLY_APPROVE = argOf("--only-approve");
const ensure = (c, m) => { if (!c) throw new Error(m); };

if (CFG.PKG !== PROD_PKG) throw new Error(`CONTRACT_ADDRESS phai la goi production ${PROD_PKG}, dang la ${CFG.PKG}`);
if (ONLY_APPROVE && !GO) throw new Error("--only-approve chi co nghia khi di kem --go");
const sel = ONLY_APPROVE ?? ONLY;
const targets = TARGETS.filter((t) => !sel || L.normAddr(t.address) === sel);
ensure(targets.length > 0, `dia chi ${sel} khong nam trong danh sach 2 don vi`);

const call = L.mkApi(null);
const views = L.makeViews();
await L.preflight(call);
const admin = L.walletNamed("admin", { create: false });
ensure(admin, "thieu vi admin trong wallets.json");
ensure(L.normAddr(admin.address) === ADMIN_ADDR, `vi admin la ${admin.address}, can ${ADMIN_ADDR}`);
console.log(`admin ${admin.address}; goi ${CFG.PKG}; API ${CFG.API}; che do ${GO ? (ONLY_APPROVE ? "GO chi approve" : "GO") : "chi doc + mo phong"}`);

// Doc get_info va kiem trang thai mong doi; tra {info, why} (why rong = dat).
async function expected(t, { afterRevoke }) {
  const info = await views.getIssuerInfo(t.address);
  if (!info) return { info, why: "get_info khong tra ve ban ghi hop le" };
  const bad = [];
  if (info.approvedBy !== ADMIN_ADDR) bad.push(`approved_by=${info.approvedBy}`);
  if (info.vcTypeMask !== MASK) bad.push(`mask=${info.vcTypeMask}`);
  if (info.cid) bad.push(`da co cid=${info.cid}`);
  if (afterRevoke ? info.status === ROLE_ACTIVE : info.status !== ROLE_ACTIVE) bad.push(`status=${info.status}`);
  return { info, why: bad.join("; ") };
}

// Dung chung thu phe duyet dang VC 2.0 co chu ky (buildApprovalVc, cung dang IssuersTab). approvedAt = bay gio,
// nen MOI don vi goi dung MOT lan (moi lan goi cho ra chung thu/bam khac nhau). Tra {doc, hash}.
// Vi cua bo do thieu keyPair.publicKeyHex (createProof can de dung did:key) nen bo sung o day.
const vcOf = (t) => buildApprovalVc({
  wallet: { ...admin, keyPair: { ...admin.keyPair, publicKeyHex: admin.publicKeyHex } },
  subjectAddress: t.address, subjectDid: `did:vnu:${L.normAddr(t.address)}`, vcTypeMask: MASK, expiresAt: 0,
  name: t.name, code: t.code, approvedAt: new Date().toISOString(),
});

// ---- che do doc + mo phong
if (!GO) {
  for (const t of targets) {
    console.log(`\n== ${t.code} ${t.address}`);
    const { info, why } = await expected(t, { afterRevoke: false });
    console.log("  get_info:", JSON.stringify(info));
    if (why) { console.log(`  DUNG: trang thai lech mong doi: ${why}`); process.exitCode = 1; continue; }
    const { doc, hash } = vcOf(t);
    console.log(`  ke hoach: ghim ${JSON.stringify(doc)}`);
    console.log(`            hash=${hash} mask=${MASK} expires=0`);
    console.log(`            revoke_issuer -> approve_issuer(${t.address}, "${MASK}", hex(cid), hash, "0")`);
    const sim = await L.simulate(admin, `${MOD.auth}::revoke_issuer`, [t.address, L.utf8Hex(REASON)]);
    console.log(`  mo phong revoke_issuer: ${sim.ok ? "THANH CONG" : "LOI"} vm=${sim.vm} gas=${sim.gas}`);
    if (!sim.ok) process.exitCode = 1;
    console.log("  ghi chu: approve_issuer KHONG mo phong duoc truoc khi revoke len chuoi (ban ghi con active => issuer_already_exists); cid cung chua co truoc khi ghim.");
  }
  console.log("\nChua gui gi. Them --go de chay that.");
  process.exit(process.exitCode ?? 0);
}

// ---- chay that
await L.login(call, admin);
const rerun = (a) => `cd frontend && ../tests/node_modules/.bin/tsx ../eval/live/reapprove-names.mjs --go --only-approve ${a}`;
const done = [];
for (const t of targets) {
  console.log(`\n== ${t.code} ${t.address}`);
  const pre = await expected(t, { afterRevoke: !!ONLY_APPROVE });
  if (pre.why) throw new Error(`${t.code}: trang thai lech mong doi, dung: ${pre.why}`);

  // (a) ghim chung thu truoc khi dong vao chuoi (loi ghim thi chua mat gi)
  const { doc, hash } = vcOf(t);
  const pin = await call("POST", "/ipfs/pin", { json: doc, name: `delegation-${t.address.slice(0, 10)}` }, admin.token);
  ensure(pin.status === 200 || pin.status === 201, `POST /ipfs/pin: ${pin.status} ${L.errText(pin)}`);
  ensure(typeof pin.d?.cid === "string" && pin.d.cid, "ghim chung thu phe duyet: thieu cid");
  const cid = pin.d.cid;
  console.log(`  ghim: cid=${cid} hash=${hash}`);

  // (b) revoke_issuer(caller, issuer, reason): admin dang hoat dong duoc phep (authority.move set_issuer_status)
  if (!ONLY_APPROVE) {
    const rv = await L.submit(admin, `${MOD.auth}::revoke_issuer`, [t.address, L.utf8Hex(REASON)], { maxGas: 50_000 });
    console.log(`  revoke_issuer: ${rv.ok ? "OK" : "LOI " + rv.vm} ${rv.hash}`);
    ensure(rv.ok, `${t.code}: revoke_issuer that bai (${rv.vm}); don vi van nguyen trang thai cu`);
  }

  // (c) approve_issuer(approver, issuer, mask u64, cid vec<u8>, hash vec<u8>, expires u64)
  let ap;
  try {
    ap = await L.submit(admin, `${MOD.auth}::approve_issuer`, [t.address, String(MASK), L.utf8Hex(cid), hash, "0"], { maxGas: 50_000 });
  } catch (e) { ap = { ok: false, vm: String(e.message), hash: null }; }
  console.log(`  approve_issuer: ${ap.ok ? "OK" : "LOI " + ap.vm} ${ap.hash}`);
  if (!ap.ok) {
    console.error(`\n!!! CANH BAO: ${t.address} da bi revoke${ONLY_APPROVE ? " (truoc do)" : ""} nhung approve_issuer LOI. Don vi hien KHONG con la issuer.\n!!! Chay lai chi buoc approve:\n    ${rerun(t.address)}`);
    process.exit(2);
  }

  // (d) doc lai chuoi + chung thu qua API
  let info;
  for (let i = 0; i < 10; i++) { info = await views.getIssuerInfo(t.address); if (info?.cid === cid) break; await L.sleep(1500); }
  ensure(info?.cid === cid, `${t.code}: get_info.cid=${info?.cid}, can ${cid}`);
  ensure(info.hash === hash.toLowerCase(), `${t.code}: get_info.hash=${info.hash}, can ${hash}`);
  ensure(info.status === ROLE_ACTIVE && info.vcTypeMask === MASK, `${t.code}: status=${info.status} mask=${info.vcTypeMask}`);
  const got = await views.getApprovalDoc(cid);
  ensure(got?.doc, `GET /approvals/${cid}: ${got?.missing ? "404" : "loi"}`);
  ensure(L.sha3_256Hex(got.doc) === info.hash, `${t.code}: sha3 cua chung thu tai ve khong khop hash tren chuoi`);
  ensure(got.doc.name === t.name, `${t.code}: ten ${JSON.stringify(got.doc.name)}, can ${JSON.stringify(t.name)}`);
  console.log(`  KIEM LAI DAT: status=${info.status} mask=${info.vcTypeMask} cid khop, hash khop, ten "${got.doc.name}"`);
  done.push(t.code);
}
console.log(`\nXONG: ${done.join(", ")}`);
