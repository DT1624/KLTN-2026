// Dựng dữ liệu thử TRÊN CHUỖI cho gói riêng của nhánh dev (chain.dev.env). Chạy qua `make dev-chain-seed`.
//
//   make dev-chain-seed            chế độ KHÔ (mặc định): in kế hoạch, bước nào đã làm thì "bỏ qua", bước nào chạy được
//                                  thì MÔ PHỎNG (không ghi gì lên chuỗi, không gọi faucet)
//   make dev-chain-seed GO=1       gửi thật (faucet cho ví thử thiếu gas + giao dịch)
//
// Các bước (mỗi bước đọc view trước, đã có thì bỏ qua => chạy lại được):
//   1 root: register_did            (ví local, khoá ROOT_KEY_FILE; chỉ đọc, không in)
//   2 faucet cho admin / đơn vị cấp / người học (chỉ để có gas cho chính họ)
//   3 admin, đơn vị cấp, người học: register_did (CID giả đúng hình dạng CIDv1)
//   4 root: grant_admin(admin)
//   5 root: approve_issuer(đơn vị cấp, mask 1) với chứng thư uỷ quyền do buildApprovalVc ký, GHIM THẬT:
//     đăng nhập dịch vụ LOCAL (ký nonce bằng ví root) -> POST /ipfs/pin -> CID thật; đối chiếu sha3 của bản
//     dịch vụ trả về (GET /approvals/<cid>) với hash neo; rồi mới gửi approve_issuer với CID đó.
//   6 đơn vị cấp thứ hai dev-issuer-2: cấp gas từ root (KHÔNG faucet; chỉ khi số dư < 0,2 MOVE), register_did,
//     approve_issuer (tên "Don vi cap thu 2 (dev)") cũng với chứng thư ghim thật
// Tối đa 3 giao dịch cho đơn vị cấp thứ hai (chuyển gas, register_did, approve_issuer) cộng 6 giao dịch ở trên.
//
// Chế độ khô KHÔNG ghim, KHÔNG đăng nhập, KHÔNG chuyển gas: chỉ mô phỏng (approve_issuer dùng CID giả để mô phỏng).
// Dịch vụ ghim: mặc định http://127.0.0.1:4001/api (đổi bằng DEV_API, BẮT BUỘC loopback); biến API_BASE bị bỏ qua
// nên không thể gọi nhầm API production. Ví root chưa có thực thể trong CSDL local thì tự POST /entities/register.
//
// Việc KHÔNG làm được: sửa CID/hash chứng thư của đơn vị đang active. authority.move không có hàm nào làm việc
// đó (approve_issuer đòi chưa là issuer còn sống; renew_issuer chỉ đổi expires_at; chỉ còn revoke rồi approve lại,
// nhưng revoke là vĩnh viễn với địa chỉ đó: version tăng, và task cấm). Vì vậy đơn vị cấp `dev-issuer` đã duyệt bằng CID
// giả giữ nguyên CID giả; dùng dev-issuer-2 để thử phép "Tên đơn vị cấp đã được phê duyệt".
//
// Ví thử sinh mới, lưu ở $LIVE_HOME (~/.vnu-trust-dev/wallets.json, 700/600, NGOÀI repo). Khoá không bao giờ được in.
// Việc chuyển gas ở đây là công cụ dev, chỉ cấp gas cho ví thử của chính mình; SẢN PHẨM không có chức năng chuyển token.
//
// Chạy bằng tsx để dùng chính mã giao diện (xem eval/live/lib.mjs); biến môi trường do Makefile đặt:
// CONTRACT_ADDRESS, CHAIN_FULLNODE, CHAIN_FAUCET, ROOT_ADDRESS, LIVE_HOME, ROOT_KEY_FILE.
import { readFileSync, existsSync } from "node:fs";
import * as L from "../eval/live/lib.mjs";
import { CFG, MOD } from "../eval/live/config.mjs";
import { buildApprovalVc } from "../frontend/src/lib/approvalVc";

const GO = process.argv.includes("--go");
const FAUCET_OCTAS = 100_000_000; // 1 MOVE
const GAS_GRANT_OCTAS = 100_000_000; // 1 MOVE từ root cho ví đơn vị cấp thứ hai
const MIN_GAS_OCTAS = 20_000_000n; // dưới 0,2 MOVE thì xin faucet
const fmt = (b) => (Number(b) / 1e8).toFixed(4) + " MOVE";
const die = (m) => { console.error("LỖI: " + m); process.exit(1); };

// ---- rào an toàn: đúng gói dev, không phải gói local cũ hay production
if (!/^0x[0-9a-f]{64}$/.test(CFG.PKG)) die(`CONTRACT_ADDRESS='${CFG.PKG}' không hợp lệ (chain.dev.env còn TBD? chạy make dev-chain-publish CONFIRM=1 trước).`);
const envAddr = (file) => {
  if (!existsSync(file)) return null;
  const m = readFileSync(file, "utf8").match(/^CONTRACT_ADDRESS=(\S+)/m);
  return m ? L.normAddr(m[1]) : null;
};
for (const f of ["chain.local.env", "chain.env"]) {
  const a = envAddr(new URL(`../${f}`, import.meta.url).pathname);
  if (a && a === L.normAddr(CFG.PKG)) die(`CONTRACT_ADDRESS trùng gói trong ${f}: từ chối (chỉ dùng cho gói dev).`);
}

// ---- dịch vụ ghim: chỉ loopback. Cố ý không đọc API_BASE (mặc định của eval/live trỏ Render production).
const DEV_API = (process.env.DEV_API ?? "http://127.0.0.1:4001/api").replace(/\/$/, "");
if (!/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i.test(DEV_API)) die(`DEV_API='${DEV_API}' không phải loopback: từ chối (không bao giờ gọi API production).`);
CFG.API = DEV_API; // L.mkApi đọc CFG.API lúc gọi

// ---- ví gốc (ví local) từ tệp khoá; chuẩn hoá giống deploy.sh
const keyFile = process.env.ROOT_KEY_FILE;
if (!keyFile || !existsSync(keyFile)) die("thiếu ROOT_KEY_FILE (khoá ví local).");
let k = readFileSync(keyFile, "utf8").replace(/\s+/g, "");
if (k.toLowerCase().startsWith("ed25519-priv-")) k = k.slice(13);
if (k.toLowerCase().startsWith("0x")) k = k.slice(2);
if (!/^[0-9a-fA-F]{64}$/.test(k)) die("khoá ví local không đúng dạng 64 hex.");
const root = L.mkWallet(Uint8Array.from(Buffer.from(k, "hex")), "root-local");
k = "";
if (L.normAddr(root.address) !== L.normAddr(CFG.ROOT)) die(`địa chỉ suy từ khoá (${root.address}) khác ROOT_ADDRESS (${CFG.ROOT}).`);

// ---- ví thử (tạo nếu chưa có, lưu ngoài repo)
const admin = L.walletNamed("dev-admin");
const issuer = L.walletNamed("dev-issuer");
const holder = L.walletNamed("dev-holder");
const issuer2 = L.walletNamed("dev-issuer-2");

const viewBool = async (fn, a) => (await L.view(`${fn}`, [a]))?.[0] === true;
const hasDid = (w) => viewBool(`${MOD.did}::has_active_did`, w.address);
const funded = async (w) => (await L.balance(w.address)) >= MIN_GAS_OCTAS;

let totalGas = 0;
let txCount = 0;
const summary = [];

/** Một bước: skip() true => đã làm; pre() true => đủ điều kiện chạy/mô phỏng; sim() | run() trả {ok, vm, gas}. */
async function step(name, { skip, pre, sim, run }) {
  if (await skip()) { console.log(`  BỎ QUA  ${name} (đã có trên chuỗi)`); summary.push([name, "đã có"]); return; }
  if (!(await pre())) { console.log(`  CHỜ     ${name} (điều kiện chưa đủ: chạy GO=1 để thực hiện theo thứ tự)`); summary.push([name, "chờ"]); return; }
  if (!GO) {
    const r = await sim();
    console.log(`  MÔ PHỎNG ${name}: ${r.ok ? "thành công" : "THẤT BẠI " + r.vm} gas=${r.gas}`);
    if (r.ok) totalGas += r.gas;
    summary.push([name, r.ok ? `mô phỏng đạt, gas ${r.gas}` : "mô phỏng LỖI"]);
    return;
  }
  const r = await run();
  console.log(`  ${r.ok ? "TX     " : "TXLỖI  "} ${name} gas=${r.gas} hash=${r.hash}${r.ok ? "" : " vm=" + r.vm}`);
  if (!r.ok) die(`${name} thất bại: ${r.vm}`);
  txCount++; totalGas += r.gas;
  summary.push([name, `gửi, gas ${r.gas}`]);
}

async function faucet(w) {
  const before = await L.balance(w.address);
  const res = await fetch(`${CFG.FAUCET}/mint?amount=${FAUCET_OCTAS}&address=${w.address}`, { method: "POST", signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`faucet ${res.status}: ${(await res.text()).slice(0, 150)}`);
  for (let i = 0; i < 43; i++) { // ~30 s
    if ((await L.balance(w.address)) > before) return { ok: true, gas: 0, hash: "(faucet)" };
    await L.sleep(700);
  }
  throw new Error("faucet đã nhận lệnh nhưng số dư chưa tăng sau ~30 s");
}

async function didStep(name, w, needGas = true) {
  await step(`register_did ${name}`, {
    skip: () => hasDid(w),
    pre: async () => !needGas || (await funded(w)),
    sim: async () => { const doc = L.didDocOf(w); return L.simulate(w, `${MOD.did}::register_did`, [L.utf8Hex(w.did), L.utf8Hex(L.fakeCid()), L.sha3_256Hex(doc)], 50_000); },
    run: async () => (await L.registerDidFast(w)).tx,
  });
}

async function main() {
  console.log(`Gói dev   : ${CFG.PKG}`);
  console.log(`Fullnode  : ${CFG.NODE}`);
  console.log(`Chế độ    : ${GO ? "GỬI THẬT (--go)" : "KHÔ (chỉ in kế hoạch + mô phỏng)"}`);
  console.log(`Ví gốc    : ${root.address}  (${fmt(await L.balance(root.address))})`);
  console.log(`Dịch vụ   : ${DEV_API}  (chỉ dùng ở chế độ GO, để ghim chứng thư)`);
  for (const [n, w] of [["admin", admin], ["đơn vị cấp", issuer], ["đơn vị cấp 2", issuer2], ["người học", holder]]) {
    console.log(`Ví ${n.padEnd(12)}: ${w.address}  (${fmt(await L.balance(w.address))})`);
  }
  const ra = await L.view(`${MOD.auth}::get_root_admin`, []);
  if (L.normAddr(ra?.[0]) !== L.normAddr(root.address)) die(`get_root_admin=${ra?.[0]} khác ví gốc ${root.address}: sai gói hoặc chưa publish.`);
  console.log("get_root_admin khớp ví gốc.\n");

  console.log("Kế hoạch:");
  await didStep("root", root, false);

  for (const [n, w] of [["admin", admin], ["đơn vị cấp", issuer], ["người học", holder]]) {
    await step(`faucet ${n}`, {
      skip: () => funded(w),
      pre: async () => GO, // khô: không gọi faucet
      sim: async () => ({ ok: true, gas: 0 }),
      run: () => faucet(w),
    });
  }
  await didStep("admin", admin);
  await didStep("đơn vị cấp", issuer);
  await didStep("người học", holder);

  await step("grant_admin(admin)", {
    skip: () => viewBool(`${MOD.auth}::is_active_admin`, admin.address),
    pre: () => hasDid(admin), // hợp đồng đòi DID của admin còn hoạt động
    sim: () => L.simulate(root, `${MOD.auth}::grant_admin`, [admin.address], 50_000),
    run: () => L.submit(root, `${MOD.auth}::grant_admin`, [admin.address], { maxGas: 50_000, skipSelfCheck: true }),
  });

  // Chứng thư uỷ quyền: VC 2.0 ký bởi root, băm của bản đủ proof được neo. approvedAt đổi theo giờ nên hash đổi
  // theo mỗi lần dựng: doc ghim và hash neo PHẢI cùng một lần dựng (cùng `built`).
  const buildApproval = (w, name, code) => buildApprovalVc({
    // ví của lib.mjs chỉ có keyPair.privateKey; createProof (vmDidKey) cần thêm publicKeyHex
    wallet: { ...root, keyPair: { ...root.keyPair, publicKeyHex: root.publicKeyHex } }, subjectAddress: w.address, subjectDid: w.did, vcTypeMask: 1, expiresAt: 0,
    name, code, approvedAt: new Date().toISOString(),
  });

  // Ghim thật qua dịch vụ local: đăng nhập bằng ví root (ký nonce), POST /ipfs/pin, đối chiếu sha3 với hash neo.
  const call = L.mkApi(null);
  let rootLogged = false;
  const pinApproval = async (w, built) => {
    if (!rootLogged) {
      const h = await call("GET", "/health", null, null, { name: "GET /health" });
      if (h.status !== 200) die(`dịch vụ local ${DEV_API} không trả lời /health (${h.status}): chạy ./scripts/dev.sh up go.`);
      try { await L.login(call, root); } catch (e) {
        if (!/chưa đăng ký/.test(String(e?.message))) throw e;
        // Dịch vụ chỉ phát nonce cho địa chỉ đã có thực thể: đăng ký root vào CSDL LOCAL rồi đăng nhập lại.
        const r = await call("POST", "/entities/register", { address: root.address, publicKeyHex: root.publicKeyHex, did: root.did, label: "Root (dev)" });
        if (r.status !== 201) die(`đăng ký root vào dịch vụ local: ${r.status} ${L.errText(r)}`);
        await L.login(call, root);
      }
      rootLogged = true;
    }
    const pin = await call("POST", "/ipfs/pin", { json: built.doc, name: `delegation-${w.address.slice(0, 10)}` }, root.token);
    if (pin.status !== 200 && pin.status !== 201) die(`POST /ipfs/pin: ${pin.status} ${L.errText(pin)}`);
    const cid = pin.d?.cid;
    if (typeof cid !== "string" || !cid) die("ghim chứng thư: thiếu cid");
    // Đọc lại từ dịch vụ rồi băm: sai hash => dừng TRƯỚC khi neo; chưa đọc được (Pinata chậm) => cảnh báo.
    let back = null;
    for (let i = 0; i < 8 && !back; i++) {
      const g = await call("GET", `/approvals/${cid}`, null, null, { name: "GET /approvals/:cid" });
      if (g.status === 200 && g.d) back = g.d; else await L.sleep(3000);
    }
    if (!back) console.log(`    CẢNH BÁO: chưa đọc lại được ${cid} để đối chiếu sha3 (vẫn neo; bản ghim là chính doc vừa gửi)`);
    else if (L.sha3_256Hex(back) !== built.hash) die(`sha3 của chứng thư ghim (${cid}) khác hash neo ${built.hash}: dừng, chưa neo gì.`);
    else console.log(`    đã ghim ${cid}, sha3 khớp hash neo`);
    return cid;
  };

  const approveStep = async (label, w, name, code) => {
    await step(`approve_issuer(${label}, mask 1) chứng thư ghim thật`, {
      skip: () => viewBool(`${MOD.auth}::is_active_issuer`, w.address),
      pre: () => hasDid(w),
      // khô: CID giả chỉ để mô phỏng, không ghim
      sim: () => L.simulate(root, `${MOD.auth}::approve_issuer`, [w.address, "1", L.utf8Hex(L.fakeCid()), buildApproval(w, name, code).hash, "0"], 100_000),
      run: async () => {
        const built = buildApproval(w, name, code);
        const cid = await pinApproval(w, built);
        return L.submit(root, `${MOD.auth}::approve_issuer`, [w.address, "1", L.utf8Hex(cid), built.hash, "0"], { maxGas: 100_000, skipSelfCheck: true });
      },
    });
  };
  await approveStep("đơn vị cấp", issuer, "Don vi cap thu (dev)", "DEV");

  // Đơn vị cấp thứ hai. Gas từ ví root (faucet đang 429), chỉ khi thiếu; công cụ dev, không phải chức năng sản phẩm.
  await step("cấp gas 1 MOVE từ root cho đơn vị cấp 2 (aptos_account::transfer)", {
    skip: () => funded(issuer2),
    pre: async () => GO, // khô: không chuyển
    sim: async () => ({ ok: true, gas: 0 }),
    run: async () => {
      if ((await L.balance(root.address)) < BigInt(GAS_GRANT_OCTAS) + 50_000_000n) die("ví root không đủ số dư để cấp gas (cần >= 1,5 MOVE).");
      return L.fundFrom(root, issuer2, GAS_GRANT_OCTAS);
    },
  });
  await didStep("đơn vị cấp 2", issuer2);
  await approveStep("đơn vị cấp 2", issuer2, "Don vi cap thu 2 (dev)", "DEV2");

  console.log(`\n${GO ? "Đã gửi" : "Ước tính (các bước mô phỏng được)"}: ${GO ? txCount + " giao dịch, " : ""}gas ${totalGas} đơn vị`);
  if (!GO) console.log("Chưa gửi gì. Gửi thật: make dev-chain-seed GO=1 (chạy lại nhiều lần được; bước đã có thì bỏ qua).");
}

try { await main(); } catch (e) { console.error("LỖI:", String(e?.message ?? e).slice(0, 400)); process.exit(1); }
