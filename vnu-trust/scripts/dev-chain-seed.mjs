// Dựng dữ liệu thử TRÊN CHUỖI cho gói v3 (gói THỬ do publish riêng, root = hội đồng multisig). Chạy từ frontend/ bằng tsx:
//
//   cd frontend && CHAIN_ENV=<tệp chuỗi> LIVE_HOME=<thư mục ví> ../tests/node_modules/.bin/tsx ../scripts/dev-chain-seed.mjs [--go] [--no-roles]
//
//   khô (mặc định)  in kế hoạch; bước đã làm thì "bỏ qua", bước chạy được thì MÔ PHỎNG (không ghi gì, không gọi faucet)
//   --go            gửi thật
//   --no-roles      chỉ cấp gas + DID, KHÔNG cấp quyền admin / phê duyệt đơn vị cấp: để eval/live/dev-flow.mjs tự làm
//                   hai việc đó (và ghi chỉ mục dịch vụ) trên CSDL trống
//
// CHAIN_ENV là tệp chuỗi của gói THỬ, có CONTRACT_ADDRESS, CHAIN_FULLNODE, COUNCIL_ADDRESS (do scripts/council-setup.mjs ghi):
//   localnet : .run/localnet/chain.env  (LIVE_HOME = .run/localnet, cùng thư mục với wallets.json của council-setup)
//   testnet  : chain.dev.env            (LIVE_HOME = ~/.vnu-trust-dev)
// Rào (scripts/lib/chain-tx.mjs): nút là 127.0.0.1 hoặc chain_id 2 (Aptos testnet), gói KHÁC chain.env, chain.local.env, 0xd46f…, 0x1fce…,
// root hiện tại phải là COUNCIL_ADDRESS (chưa chuyển root cho hội đồng thì dừng), chủ sở hữu/ngưỡng hội đồng khớp ví council-1..3.
//
// Các bước (mỗi bước đọc view trước, đã có thì bỏ qua => chạy lại được):
//   1 cấp gas cho ví thử và ví hội đồng còn thiếu: chuyển từ ví local (aptos_account::transfer; chỉ thử faucet khi CHAIN_FAUCET có giá trị, Aptos testnet không có);
//     localnet chỉ dùng ví local (<thư mục CHAIN_ENV>/root.key). Công cụ dev: sản phẩm không có chức năng chuyển token
//   2 register_did cho dev-admin, dev-issuer, dev-issuer-2, dev-holder, council-1..3 (CID giả đúng hình dạng CIDv1)
//   3 hội đồng grant_admin(dev-admin): council-1 tạo, council-2 phê duyệt rồi thực thi (multisig_payload kèm payload, kiểm R3)
//   4 dev-admin approve_issuer cho dev-issuer (không hạn) và dev-issuer-2 (hạn +90 ngày: để dev-flow thử renew_issuer), mask 1,
//     với chứng thư uỷ quyền do buildApprovalVc ký bằng khoá dev-admin (did:key) và GHIM THẬT qua dịch vụ LOCAL
//     (đăng nhập ký nonce, POST /ipfs/pin, đọc lại /approvals/<cid>, so sha3 với hash neo TRƯỚC khi neo)
//
// Dịch vụ ghim: mặc định http://127.0.0.1:4001/api (đổi bằng DEV_API, BẮT BUỘC loopback); API_BASE bị bỏ qua nên không thể
// gọi nhầm API production. Chế độ khô KHÔNG ghim, KHÔNG đăng nhập, KHÔNG chuyển gas.
// Ví thử sinh mới, lưu ở $LIVE_HOME/wallets.json (700/600, NGOÀI repo). Khoá không bao giờ được in.
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { connect, pad64, walletFromKeyFile } from "./lib/chain-tx.mjs";

const argv = process.argv.slice(2);
const GO = argv.includes("--go");
const NO_ROLES = argv.includes("--no-roles");
const NO_FAUCET = argv.includes("--no-faucet");
const FUND_OCTAS = BigInt(process.env.SEED_FUND_OCTAS ?? 40_000_000); // 0,4 APT cho ví thử
const COUNCIL_MIN = 25_000_000n; // 0,25 APT cho ví hội đồng (khớp council-setup fund)
const MIN_GAS_OCTAS = 15_000_000n; // dưới 0,15 APT thì cấp thêm
const fmt = (b) => (Number(b) / 1e8).toFixed(4) + " APT";
const die = (m) => { console.error("LỖI: " + m); process.exit(1); };

// ---- rào gói/nút TRƯỚC khi nạp thư viện đo (config.mjs đọc môi trường lúc nạp)
if (!process.env.CHAIN_ENV) die("thiếu CHAIN_ENV=<tệp chuỗi của gói thử> (.run/localnet/chain.env hoặc chain.dev.env). Không có mặc định, để không chạm nhầm gói khác.");
const ENV_FILE = resolve(process.env.CHAIN_ENV);
const MS_FNS = ["create_transaction", "approve_transaction"].map((f) => `0x1::multisig_account::${f}`);
const chain = await connect(ENV_FILE, { allow: [...MS_FNS, "0x1::aptos_account::transfer"] });
const COUNCIL = chain.env.COUNCIL_ADDRESS ? pad64(chain.env.COUNCIL_ADDRESS) : die(`${ENV_FILE} chưa có COUNCIL_ADDRESS: chạy scripts/council-setup.mjs create / propose-root / accept-root trước.`);
const envDir = dirname(ENV_FILE);
process.env.CONTRACT_ADDRESS = chain.PKG;
process.env.CHAIN_FULLNODE = chain.NODE;
process.env.CHAIN_ID = String(chain.chainId);
if (chain.env.CHAIN_FAUCET) process.env.CHAIN_FAUCET = chain.env.CHAIN_FAUCET;
process.env.ROOT_ADDRESS = COUNCIL;
process.env.LIVE_HOME ??= existsSync(join(envDir, "wallets.json")) ? envDir : `${homedir()}/.vnu-trust-dev`;
process.env.VIEW_GAP_MS ??= chain.local ? "50" : "400"; // nút công khai giới hạn tần suất (bài học 23)
const L = await import("../eval/live/lib.mjs");
const { CFG, MOD } = await import("../eval/live/config.mjs");
if (L.normAddr(CFG.PKG) !== chain.PKG) die(`CFG.PKG=${CFG.PKG} lệch gói trong ${ENV_FILE} (${chain.PKG})`);

// ---- dịch vụ ghim: chỉ loopback. Cố ý không đọc API_BASE (mặc định của eval/live trỏ Render production).
const DEV_API = (process.env.DEV_API ?? "http://127.0.0.1:4001/api").replace(/\/$/, "");
if (!/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i.test(DEV_API)) die(`DEV_API='${DEV_API}' không phải loopback: từ chối (không bao giờ gọi API production).`);
CFG.API = DEV_API; // L.mkApi đọc CFG.API lúc gọi

// ---- ví: thử (tạo ở chế độ --go) và hội đồng (do council-setup tạo)
const mkTest = (n) => L.walletNamed(n, { create: GO });
const admin = mkTest("dev-admin");
const issuer = mkTest("dev-issuer");
const issuer2 = mkTest("dev-issuer-2");
const holder = mkTest("dev-holder");
const council = ["council-1", "council-2", "council-3"].map((n) => L.walletNamed(n, { create: false }));
if (council.some((w) => !w)) die(`thiếu ví council-1..3 trong ${process.env.LIVE_HOME}/wallets.json: chạy scripts/council-setup.mjs wallets --go --wallets <cùng tệp>.`);
const missing = [["dev-admin", admin], ["dev-issuer", issuer], ["dev-issuer-2", issuer2], ["dev-holder", holder]].filter(([, w]) => !w).map(([n]) => n);

// ---- ví local (nguồn cấp gas) chỉ nạp khi cần
let bank = null;
const localWallet = () => {
  if (bank) return bank;
  const f = process.env.ROOT_KEY_FILE ?? (existsSync(join(envDir, "root.key")) ? join(envDir, "root.key") : `${homedir()}/.vnu-trust-local/key.hex`);
  if (!existsSync(f)) die(`không có tệp khoá ví local (${f}); đặt ROOT_KEY_FILE.`);
  bank = walletFromKeyFile(f, "local");
  return bank;
};

const viewBool = async (fn, ...a) => (await L.view(fn, a))?.[0] === true;
const hasDid = (w) => viewBool(`${MOD.did}::has_active_did`, w.address);
const funded = async (w, min = MIN_GAS_OCTAS) => (await L.balance(w.address)) >= min;

let totalGas = 0;
let txCount = 0;
const summary = [];

/** Một bước: skip() true => đã làm; pre() true => đủ điều kiện chạy/mô phỏng; sim() | run() trả {ok, vm, gas}. */
async function step(name, { skip, pre, sim, run }) {
  if (await skip()) { console.log(`  BỎ QUA  ${name} (đã có trên chuỗi)`); summary.push([name, "đã có"]); return; }
  if (!(await pre())) { console.log(`  CHỜ     ${name} (điều kiện chưa đủ: chạy --go để thực hiện theo thứ tự)`); summary.push([name, "chờ"]); return; }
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

/** Cấp gas tới `target` octas: chuyển từ ví local (faucet chỉ thử khi CHAIN_FAUCET có giá trị; Aptos testnet không có). */
async function topUp(w, target) {
  const before = await L.balance(w.address);
  if (before >= target) return { ok: true, gas: 0, hash: "(đủ)" };
  const need = target - before;
  if (!chain.local && chain.env.CHAIN_FAUCET && !NO_FAUCET) {
    try {
      const res = await fetch(`${chain.env.CHAIN_FAUCET.replace(/\/$/, "")}/mint?amount=${need}&address=${w.address}`, { method: "POST", signal: AbortSignal.timeout(20_000) });
      if (res.ok) for (let i = 0; i < 30; i++) { await L.sleep(700); if ((await L.balance(w.address)) > before) return { ok: true, gas: 0, hash: "(faucet)" }; }
      else console.log(`    faucet từ chối (${res.status}), chuyển sang ví local`);
    } catch (e) { console.log(`    faucet lỗi (${String(e.message).slice(0, 80)}), chuyển sang ví local`); }
  }
  const have = await L.balance(w.address);
  const left = target - have;
  if (left <= 0n) return { ok: true, gas: 0, hash: "(faucet)" };
  const b = localWallet();
  if ((await L.balance(b.address)) < left + 50_000_000n) die(`ví local ${b.address} không đủ số dư để cấp gas (cần >= ${fmt(left + 50_000_000n)}).`);
  const t = await L.fundFrom(b, w, Number(left));
  return { ok: t.ok, gas: t.gas, hash: t.hash, vm: t.vm };
}

async function didStep(name, w) {
  await step(`register_did ${name}`, {
    skip: () => hasDid(w),
    pre: () => funded(w),
    sim: () => L.simulate(w, `${MOD.did}::register_did`, [L.utf8Hex(w.did), L.utf8Hex(L.fakeCid()), L.sha3_256Hex(L.didDocOf(w))], 50_000),
    run: async () => (await L.registerDidFast(w)).tx,
  });
}

async function main() {
  console.log(`Gói       : ${chain.PKG}`);
  console.log(`Fullnode  : ${chain.NODE} (chain_id ${chain.chainId})`);
  console.log(`Hội đồng  : ${COUNCIL}`);
  console.log(`Chế độ    : ${GO ? "GỬI THẬT (--go)" : "KHÔ (chỉ in kế hoạch + mô phỏng)"}${NO_ROLES ? ", không cấp quyền (--no-roles)" : ""}`);
  console.log(`Dịch vụ   : ${DEV_API}  (chỉ dùng ở --go, để ghim chứng thư)`);
  if (missing.length) { console.log(`Ví thử chưa có: ${missing.join(", ")} — sẽ được tạo ở --go (lưu ${process.env.LIVE_HOME}/wallets.json). Dừng ở chế độ khô.`); return; }
  const all = [["dev-admin", admin], ["dev-issuer", issuer], ["dev-issuer-2", issuer2], ["dev-holder", holder], ...council.map((w) => [w.name, w])];
  for (const [n, w] of all) console.log(`Ví ${n.padEnd(12)}: ${w.address}  (${fmt(await L.balance(w.address))})`);

  // ---- rào: root = hội đồng, chủ sở hữu và ngưỡng khớp ví council-1..3
  const ra = L.normAddr((await L.view(`${MOD.auth}::get_root_admin`, []))?.[0]);
  if (ra !== COUNCIL) die(`get_root_admin=${ra} khác COUNCIL_ADDRESS=${COUNCIL}: hội đồng chưa nhận root (council-setup propose-root, accept-root).`);
  const owners = ((await L.view("0x1::multisig_account::owners", [COUNCIL]))?.[0] ?? []).map(L.normAddr).sort();
  const want = council.map((w) => L.normAddr(w.address)).sort();
  const thr = Number((await L.view("0x1::multisig_account::num_signatures_required", [COUNCIL]))?.[0]);
  if (JSON.stringify(owners) !== JSON.stringify(want) || thr !== 2) die(`hội đồng sai cấu hình: owners=${owners.join(",")} ngưỡng=${thr} (cần ví council-1..3, ngưỡng 2).`);
  console.log("Root = hội đồng; chủ sở hữu và ngưỡng 2/3 khớp ví council-1..3.\n");

  console.log("Kế hoạch:");
  for (const [n, w] of all) {
    const isC = n.startsWith("council");
    await step(`cấp gas ${n}`, {
      skip: () => funded(w, isC ? COUNCIL_MIN / 2n : MIN_GAS_OCTAS),
      pre: async () => GO, // khô: không gọi faucet / chuyển
      sim: async () => ({ ok: true, gas: 0 }),
      run: () => topUp(w, isC ? COUNCIL_MIN : FUND_OCTAS),
    });
  }
  for (const [n, w] of all) await didStep(n, w);
  if (NO_ROLES) { console.log("\n--no-roles: bỏ qua grant_admin và approve_issuer."); }
  else await roles();

  console.log(`\n${GO ? "Đã gửi" : "Ước tính (các bước mô phỏng được)"}: ${GO ? txCount + " giao dịch, " : ""}gas ${totalGas} đơn vị`);
  if (!GO) console.log("Chưa gửi gì. Gửi thật: thêm --go (chạy lại nhiều lần được; bước đã có thì bỏ qua).");
}

async function roles() {
  const [c1, c2] = council;
  const grantArgs = [admin.address];
  await step("hội đồng grant_admin(dev-admin)", {
    skip: () => viewBool(`${MOD.auth}::is_active_admin`, admin.address),
    pre: async () => (await hasDid(admin)) && (await funded(c1)) && (await funded(c2)), // hợp đồng đòi DID của admin còn hoạt động
    // khô: chỉ mô phỏng được bước TẠO giao dịch hội đồng (các bước sau phụ thuộc giao dịch trước)
    sim: async () => {
      const bytes = await chain.multisigPayloadBytes({ type: "entry_function_payload", function: `${MOD.auth}::grant_admin`, type_arguments: [], arguments: grantArgs });
      return L.simulate(c1, "0x1::multisig_account::create_transaction", [COUNCIL, L.hex(bytes)], 200_000);
    },
    run: async () => {
      let r;
      try {
        r = await L.councilExec(chain, { ms: COUNCIL, c: council, inner: { fn: `${MOD.auth}::grant_admin`, args: grantArgs }, votes: 2, label: "grant_admin(dev-admin)" });
      } catch (e) { for (const t of e.txs ?? []) console.log(`    tx ${t.label} ${t.ok ? "ok" : "LỖI " + t.vm} gas=${t.gas} ${t.hash}`); throw e; }
      for (const t of r.txs) { console.log(`    tx ${t.label} gas=${t.gas} ${t.hash}`); totalGas += t.gas; txCount++; }
      txCount--; totalGas -= r.exec.gas; // giao dịch thực thi được step() cộng ở ngoài
      return r.exec;
    },
  });

  // Chứng thư uỷ quyền: VC 2.0 ký bởi dev-admin, băm của bản đủ proof được neo. approvedAt đổi theo giờ nên hash đổi theo mỗi
  // lần dựng: doc ghim và hash neo PHẢI cùng một lần dựng (cùng `built`).
  const call = L.mkApi(null);
  let adminLogged = false;
  const pinApproval = async (w, built) => {
    if (!adminLogged) {
      const h = await call("GET", "/health", null, null, { name: "GET /health" });
      if (h.status !== 200) die(`dịch vụ local ${DEV_API} không trả lời /health (${h.status}): chạy ./scripts/dev.sh up go.`);
      await L.ensureLogin(call, admin, "Quản trị viên (thử)");
      adminLogged = true;
    }
    const p = await L.pinApproval(call, admin, built, w.address.slice(0, 10));
    console.log(p.verified ? `    đã ghim ${p.cid}, sha3 khớp hash neo` : `    CẢNH BÁO: chưa đọc lại được ${p.cid} để đối chiếu sha3 (vẫn neo; bản ghim là chính doc vừa gửi)`);
    return p.cid;
  };
  const approveStep = async (label, w, name, code, expiresAt) => {
    await step(`approve_issuer(${label}, mask 1${expiresAt ? ", hạn +90 ngày" : ""}) chứng thư ghim thật`, {
      skip: () => viewBool(`${MOD.auth}::is_active_issuer`, w.address),
      pre: async () => (await hasDid(w)) && (await viewBool(`${MOD.auth}::is_active_admin`, admin.address)),
      // khô: CID giả chỉ để mô phỏng, không ghim
      sim: () => L.simulate(admin, `${MOD.auth}::approve_issuer`, [w.address, "1", L.utf8Hex(L.fakeCid()), L.buildApproval(admin, w, { name, code, expiresAt }).hash, String(expiresAt)], 100_000),
      run: async () => {
        const built = L.buildApproval(admin, w, { name, code, expiresAt });
        const cid = await pinApproval(w, built);
        return L.submit(admin, `${MOD.auth}::approve_issuer`, [w.address, "1", L.utf8Hex(cid), built.hash, String(expiresAt)], { maxGas: 100_000, skipSelfCheck: true });
      },
    });
  };
  await approveStep("dev-issuer", issuer, "Don vi cap thu (dev)", "DEV", 0);
  await approveStep("dev-issuer-2", issuer2, "Don vi cap thu 2 (dev)", "DEV2", Math.floor(Date.now() / 1000) + 90 * 86400);
}

try { await main(); } catch (e) { console.error("LỖI:", String(e?.message ?? e).slice(0, 400)); process.exit(1); }
