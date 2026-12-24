#!/usr/bin/env node
// CONG CU DEV (P4): dung hoi dong da chu ky (multisig 2/3) lam root + chu object cua goi THU, tren localnet hoac
// goi dev tren testnet. KHONG dung cho production (rao trong scripts/lib/chain-tx.mjs tu choi chain.env / chain.local.env /
// 0xd46f… / 0x1fce… va moi nut khong phai 127.0.0.1 hoac chain_id 2 = Aptos testnet).
//
//   node scripts/council-setup.mjs <lenh> --env <tep chain env> --wallets <tep vi> [--go] [tuy chon]
//
//   wallets          them <prefix>-1..N vao tep vi neu chua co (ghi nguyen tu + .bak, 600; khong sua/xoa khoa cu)
//   fund             cap gas cho vi hoi dong (aptos_account::transfer tu vi local; chi thu faucet khi CHAIN_FAUCET co gia tri, Aptos testnet khong co). CONG CU DEV:
//                    san pham khong co chuc nang chuyen token; lenh nay chi cap gas cho vi thu cua chinh du an
//   create           tao multisig K/N (mac dinh 2/3; create_with_owners_then_remove_bootstrapper), ghi COUNCIL_ADDRESS vao tep env
//   status           in root, pending, owners, nguong, chu object, upgrade_number, so du
//   propose-root     vi local de cu multisig lam root
//   accept-root      c1 tao, c2 phe duyet (neu chua du nguong) + thuc thi accept_root; kiem get_root_admin
//   transfer-object  vi local chuyen object goi cho multisig (mo phong truoc; abort => dung); doc lai ObjectCore.owner
//   upgrade-noop     nang cap goi (cung bytecode) qua multisig; kiem upgrade_number +1
//
// MAC DINH KHO: chi doc + mo phong + in ke hoach. Co --go moi gui giao dich that.
// Hoi dong: --owners N (mac dinh 3, 2..10), --threshold K (mac dinh 2, 1..N), --prefix <ten> (mac dinh council; vi <ten>-1..N).
//   Cac lenh dung multisig da co (accept-root, upgrade-noop) doi owners/nguong tren chuoi khop cac co nay, khong thi dung.
//   Vi du 3/5: wallets|fund|create --owners 5 --threshold 3 ... ; accept-root can 1 phe duyet (c3) + c2 thuc thi.
// Tuy chon: --root-key <tep> (khoa "vi local": mac dinh <thu muc cua --env>/root.key neu co, khong thi ~/.vnu-trust-local/key.hex),
//   --multisig <dia chi> (thay COUNCIL_ADDRESS), --amount <octas> (fund, mac dinh 25000000 = 0,25 APT), --to c1,c2 (fund: ten vi),
//   --resume-seq <N> (accept-root/upgrade-noop: noi tiep de xuat #N dang cho, kiem payload khop),
//   --no-faucet, --cli <aptos> --root-admin <dia chi> (upgrade-noop: gia tri root_admin luc build, mac dinh dia chi vi local).
// Khoa chi doc tu tep, KHONG bao gio in.
import { existsSync, readFileSync, writeFileSync, renameSync, copyFileSync, chmodSync, mkdirSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import {
  REPO, connect, entryPayload, multisigPayload, newPrivateKey, walletFromPriv, walletFromHex, walletFromKeyFile,
  hex, pad64, sha3hex, sleep,
} from "./lib/chain-tx.mjs";

const argv = process.argv.slice(2);
const cmd = argv[0];
const flag = (n) => argv.includes(n);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : d; };
const GO = flag("--go");
const COMMANDS = ["wallets", "fund", "create", "status", "propose-root", "accept-root", "transfer-object", "upgrade-noop"];
const die = (m, code = 1) => { console.error("LỖI: " + m); process.exit(code); };
const blocked = (m) => { console.error("DỪNG: " + m); process.exit(2); };

if (!cmd || cmd === "--help" || cmd === "-h" || !COMMANDS.includes(cmd)) {
  console.log("node scripts/council-setup.mjs <" + COMMANDS.join("|") + "> --env <tệp> --wallets <tệp> [--go]  (xem đầu tệp)");
  process.exit(cmd && !COMMANDS.includes(cmd) && !cmd.startsWith("-") ? 1 : 0);
}
const ENV = opt("--env");
const WFILE = opt("--wallets");
if (!ENV || !WFILE) die("cần --env <tệp chain env> và --wallets <tệp ví>");

// ---------------------------------------------------------------- ví
// Số thành viên N (2..10), ngưỡng K (1..N), tiền tố tên ví: mặc định 3 / 2 / "council".
const intOpt = (n, d) => { const s = opt(n, String(d)); if (!/^\d+$/.test(s)) die(`${n} phải là số nguyên (nhận "${s}")`); return Number(s); };
const N_OWNERS = intOpt("--owners", 3);
const THRESHOLD = intOpt("--threshold", 2);
const PREFIX = opt("--prefix", "council");
if (N_OWNERS < 2 || N_OWNERS > 10) die(`--owners phải trong 2..10 (nhận ${N_OWNERS})`);
if (THRESHOLD < 1 || THRESHOLD > N_OWNERS) die(`--threshold phải trong 1..${N_OWNERS} (nhận ${THRESHOLD})`);
if (!/^[A-Za-z0-9_.-]+$/.test(PREFIX)) die(`--prefix chỉ gồm chữ, số, "_", ".", "-" (nhận "${PREFIX}")`);
const COUNCIL = Array.from({ length: N_OWNERS }, (_, i) => `${PREFIX}-${i + 1}`);

function readStore() {
  if (!existsSync(WFILE)) return {};
  try { return JSON.parse(readFileSync(WFILE, "utf8")); } catch { die(`${WFILE} không phải JSON; dừng để không ghi đè`); }
}
const wallet = (name) => {
  const e = readStore()[name];
  if (!e?.privateKeyHex) die(`thiếu ví ${name} trong ${WFILE} (chạy: wallets --go)`);
  return walletFromHex(e.privateKeyHex, name);
};

/** Thêm ví còn thiếu: ghi nguyên tử (tệp tạm 600 rồi rename), bản sao .bak, không đổi khoá cũ. */
function addWallets(names) {
  const st = readStore();
  const old = JSON.parse(JSON.stringify(st));
  const added = [];
  for (const n of names) {
    if (st[n]) continue;
    const w = walletFromPriv(newPrivateKey(), n);
    st[n] = { address: w.address, privateKeyHex: hex(w.priv), createdAt: new Date().toISOString() };
    added.push(n);
  }
  if (!added.length) return added;
  mkdirSync(dirname(resolve(WFILE)), { recursive: true, mode: 0o700 });
  if (existsSync(WFILE)) { copyFileSync(WFILE, WFILE + ".bak"); chmodSync(WFILE + ".bak", 0o600); }
  const tmp = `${WFILE}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(st, null, 1), { mode: 0o600 });
  renameSync(tmp, WFILE);
  chmodSync(WFILE, 0o600);
  const after = JSON.parse(readFileSync(WFILE, "utf8"));
  for (const k of Object.keys(old)) if (JSON.stringify(after[k]) !== JSON.stringify(old[k])) die(`khoá ${k} bị đổi sau khi ghi (khôi phục từ ${WFILE}.bak)`);
  return added;
}

/** "Ví local": khoá gốc của gói thử. Localnet: root.key cạnh tệp env; testnet: ~/.vnu-trust-local/key.hex. */
function localWallet() {
  const f = opt("--root-key") ?? (existsSync(join(dirname(resolve(ENV)), "root.key")) ? join(dirname(resolve(ENV)), "root.key") : `${homedir()}/.vnu-trust-local/key.hex`);
  if (!existsSync(f)) die(`không có tệp khoá ví local (${f})`);
  return walletFromKeyFile(f, "local");
}

// ---------------------------------------------------------------- tệp env
/** Ghi KEY=value vào tệp env: thay dòng cũ hoặc nối cuối; ghi nguyên tử, giữ quyền. */
function setEnvVar(file, key, value) {
  const src = readFileSync(file, "utf8");
  const line = `${key}=${value}`;
  const re = new RegExp(`^${key}=.*$`, "m");
  const out = re.test(src) ? src.replace(re, line) : src + (src.endsWith("\n") ? "" : "\n") + line + "\n";
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, out, { mode: statSync(file).mode & 0o777 });
  renameSync(tmp, file);
}

// ---------------------------------------------------------------- chuỗi
const MS_FNS = ["create_with_owners_then_remove_bootstrapper", "create_transaction", "create_transaction_with_hash", "approve_transaction"]
  .map((f) => `0x1::multisig_account::${f}`);
const ALLOW = {
  wallets: [], status: [], create: MS_FNS, "propose-root": [], "accept-root": MS_FNS, "transfer-object": ["0x1::object::transfer"],
  "upgrade-noop": [...MS_FNS, "0x1::object_code_deployment::upgrade"],
  fund: ["0x1::aptos_account::transfer"], // chỉ cấp gas cho ví thử trong tệp ví (xem fund())
}[cmd];
const chain = await connect(ENV, { allow: ALLOW }).catch((e) => die(String(e.message ?? e).slice(0, 300)));
const PKG = chain.PKG;
const fn = (m, f) => `${PKG}::${m}::${f}`;
const MA = "0x1::multisig_account::";
const CORE = "0x1::object::ObjectCore";
console.log(`môi trường: ${chain.NODE} (chain_id ${chain.chainId})  gói: ${PKG}  chế độ: ${GO ? "GỬI THẬT (--go)" : "KHÔ (mô phỏng, không gửi)"}`);

const msAddr = () => {
  const a = opt("--multisig") ?? chain.env.COUNCIL_ADDRESS;
  if (!a || !/^0x[0-9a-fA-F]+$/.test(a)) die("chưa có địa chỉ hội đồng (chạy create --go, hoặc --multisig <địa chỉ>)");
  return pad64(a);
};
const first = async (f, args) => (await chain.view(f, args))[0];
const rootAdmin = async () => pad64(await first(fn("authority", "get_root_admin"), []));
const objectOwner = async () => { const r = await chain.resource(PKG, CORE); return r ? pad64(r.data.owner) : null; };
const upgradeNumber = async () => {
  const r = await chain.resource(PKG, "0x1::code::PackageRegistry");
  return r?.data?.packages?.[0] ? Number(r.data.packages[0].upgrade_number) : null;
};

/** Mô phỏng rồi (nếu --go) gửi. Mô phỏng hỏng hoặc giao dịch hỏng => DỪNG (mã 2) kèm mã abort đã dịch. */
async function doTx(w, payload, label, { maxGas = 200_000, noSim = false } = {}) {
  if (!noSim) {
    const s = await chain.simulate(w, payload, { maxGas });
    console.log(`  [mô phỏng] ${label} (${w.name}): ${s.ok ? "đạt" : "ABORT"} gas=${s.gas}${s.ok ? "" : "  " + s.abort.text}`);
    if (!s.ok) blocked(`mô phỏng ${label} không đạt: ${s.abort.text}`);
  }
  if (!GO) return null;
  const r = await chain.send(w, payload, { maxGas });
  console.log(`  [gửi] ${label} (${w.name}): ${r.ok ? "thành công" : "HỎNG"} gas=${r.gas} ${r.hash}`);
  if (!r.ok) blocked(`${label} hỏng trên chuỗi: ${r.abort?.text ?? r.vm}`);
  return r;
}

/** Quy trình multisig: c1 tạo, phê duyệt thêm chỉ khi thiếu phiếu (người thực thi tự được tính), c2 thực thi KÈM payload tường minh (R3: đòi sự kiện Succeeded). */
async function viaCouncil(ms, inner, label, { withHash = false, maxGas = 200_000 } = {}) {
  // Cờ --owners/--threshold/--prefix phải khớp hội đồng thật trên chuỗi, không thì phiếu tính sai và giao dịch kẹt.
  const stNow = readStore();
  const want = COUNCIL.map((n) => (stNow[n] ? pad64(stNow[n].address) : n)).sort();
  const onChainOwners = (await first(MA + "owners", [ms])).map(pad64).sort();
  const onChainTh = Number(await first(MA + "num_signatures_required", [ms]));
  if (JSON.stringify(want) !== JSON.stringify(onChainOwners) || onChainTh !== THRESHOLD)
    blocked(`hội đồng ${ms} trên chuỗi: ${onChainOwners.length} chủ, ngưỡng ${onChainTh}; cờ đang là ${N_OWNERS} chủ (${PREFIX}-*), ngưỡng ${THRESHOLD}; truyền đúng --owners/--threshold/--prefix`);
  const [c1, c2] = [wallet(COUNCIL[0]), wallet(COUNCIL[1])];
  const bytes = await chain.multisigPayloadBytes(inner);
  console.log(`  payload ${label}: ${bytes.length} byte, sha3 ${sha3hex(bytes)}`);
  if (bytes.length > 55_000) blocked(`payload ${bytes.length} byte vượt ~55 KB: giao dịch thực thi (kèm payload) sẽ vượt trần 64 KB của giao dịch; cần đường chia nhỏ (chưa có trong công cụ này)`);
  // --resume-seq N: nối tiếp đề xuất #N đang chờ (vd. lượt trước dừng vì 429 sau khi đã tạo/phê duyệt) thay vì tạo đề xuất trùng.
  // Chỉ nối khi đề xuất trên chuỗi chứa ĐÚNG payload này (so payload hoặc payload_hash), không thì dừng.
  const resume = opt("--resume-seq", null);
  let seq, votes = 1;
  if (resume !== null) {
    seq = Number(resume);
    const tx = await first(MA + "get_transaction", [ms, String(seq)]);
    const onPayload = tx?.payload?.vec?.[0], onHash = tx?.payload_hash?.vec?.[0];
    const same = (onPayload && onPayload.toLowerCase() === hex(bytes).toLowerCase()) || (onHash && onHash.toLowerCase() === sha3hex(bytes).toLowerCase());
    if (!same) blocked(`đề xuất #${seq} trên chuỗi không chứa đúng payload ${label}; không nối tiếp`);
    const yes = (tx?.votes?.data ?? []).filter((e) => e.value === true).map((e) => pad64(e.key));
    votes = yes.length;
    console.log(`  nối tiếp đề xuất #${seq} (${label}): payload khớp, đã có ${votes} phiếu thuận (${yes.map(short).join(", ")})`);
    if (yes.includes(pad64(c2.address))) blocked(`${c2.name} đã bỏ phiếu cho #${seq}; công cụ chỉ cho ${c2.name} thực thi`);
    if (!GO) { console.log(`  (khô) khi --go: phê duyệt thêm nếu thiếu rồi ${c2.name} thực thi`); return null; }
    let i = 2;
    while (votes + 1 < THRESHOLD) {
      while (i < COUNCIL.length && yes.includes(pad64(wallet(COUNCIL[i]).address))) i++;
      if (i >= COUNCIL.length) blocked(`không đủ thành viên chưa bỏ phiếu để đạt ngưỡng ${THRESHOLD}`);
      await doTx(wallet(COUNCIL[i]), entryPayload(MA + "approve_transaction", [ms, String(seq)]), `phê duyệt #${seq}`);
      i++; votes++;
    }
    return doTx(c2, multisigPayload(ms, inner), `thực thi #${seq} (${label})`, { maxGas });
  }
  seq = Number(await first(MA + "next_sequence_number", [ms]));
  const create = withHash
    ? entryPayload(MA + "create_transaction_with_hash", [ms, sha3hex(bytes)])
    : entryPayload(MA + "create_transaction", [ms, hex(bytes)]);
  await doTx(c1, create, `tạo giao dịch hội đồng #${seq} (${label})`);
  if (!GO) {
    console.log(`  (khô) còn lại khi --go: phê duyệt thêm chỉ khi 1 + 1 < ngưỡng ${THRESHOLD}, rồi ${c2.name} thực thi (phiếu của người thực thi tự tính) kèm payload tường minh`);
    return null;
  }
  // Người tạo đã tính 1 phiếu, người thực thi tự được tính 1 phiếu (đo localnet): chỉ phê duyệt khi 1 + 1 < ngưỡng.
  // Tổng = 1 (tạo) + (K-2) phê duyệt bởi c3..cK + 1 (thực thi) = K khi K >= 2.
  // Không phê duyệt thừa: mỗi giao dịch thừa tốn gas và thêm một bước có thể hỏng.
  while (votes + 1 < THRESHOLD) {
    const voter = wallet(COUNCIL[votes + 1]); // bỏ c2: c2 là người thực thi, phiếu của c2 đã tính ở dòng trên
    await doTx(voter, entryPayload(MA + "approve_transaction", [ms, String(seq)]), `phê duyệt #${seq}`);
    votes++;
  }
  return doTx(c2, multisigPayload(ms, inner), `thực thi #${seq} (${label})`, { maxGas });
}

const short = (a) => (a ? a.slice(0, 10) + "…" + a.slice(-6) : String(a));
const moves = (b) => (Number(b) / 1e8).toFixed(4);

// ---------------------------------------------------------------- lệnh
async function wallets() {
  const missing = COUNCIL.filter((n) => !readStore()[n]);
  if (!missing.length) console.log(`đã có đủ ${COUNCIL.join(", ")} trong ${WFILE}`);
  else if (!GO) console.log(`(khô) sẽ thêm ${missing.join(", ")} vào ${WFILE} (giữ khoá cũ, ghi .bak); chạy lại với --go`);
  else console.log(`đã thêm ${addWallets(COUNCIL).join(", ")} vào ${WFILE}`);
  const st = readStore();
  for (const n of COUNCIL) if (st[n]) console.log(`  ${n}  ${st[n].address}`);
}

async function fund() {
  const amount = BigInt(opt("--amount", "25000000"));
  const names = (opt("--to") ? opt("--to").split(",") : COUNCIL);
  const st = readStore();
  for (const n of names) if (!st[n]) die(`ví ${n} không có trong ${WFILE} (fund chỉ cấp cho ví trong tệp ví)`);
  const local = localWallet();
  const useFaucet = !chain.local && !!chain.env.CHAIN_FAUCET && !flag("--no-faucet");
  console.log(`CÔNG CỤ DEV: cấp gas cho ví thử (mục tiêu ${amount} octas = ${moves(amount)} APT/ví), nguồn ${useFaucet ? "faucet rồi " : ""}ví local ${short(local.address)} (số dư ${moves(await chain.balance(local.address))} APT)`);
  for (const n of names) {
    const a = pad64(st[n].address);
    const bal = await chain.balance(a);
    const need = amount - bal;
    if (need <= 0n) { console.log(`  ${n} ${short(a)}: ${moves(bal)} APT, đủ`); continue; }
    console.log(`  ${n} ${short(a)}: ${moves(bal)} APT, thiếu ${need} octas`);
    if (!GO) {
      const s = await chain.simulate(local, entryPayload("0x1::aptos_account::transfer", [a, String(need)]), { maxGas: 20_000 });
      console.log(`    (khô) mô phỏng transfer từ ví local: ${s.ok ? "đạt" : "ABORT " + s.abort.text}${useFaucet ? "; faucet được thử trước khi --go" : ""}`);
      continue;
    }
    let done = false;
    if (useFaucet) {
      try {
        const r = await fetch(`${chain.env.CHAIN_FAUCET.replace(/\/$/, "")}/mint?amount=${need}&address=${a}`, { method: "POST", signal: AbortSignal.timeout(20_000) });
        if (r.ok) {
          for (let i = 0; i < 20 && !done; i++) { await sleep(700); done = (await chain.balance(a)) > bal; }
        } else console.log(`    faucet từ chối (${r.status}), chuyển sang ví local`);
      } catch (e) { console.log(`    faucet lỗi (${String(e.message).slice(0, 80)}), chuyển sang ví local`); }
      if (done) console.log(`    faucet: số dư ${moves(await chain.balance(a))} APT`);
    }
    if (!done) await doTx(local, entryPayload("0x1::aptos_account::transfer", [a, String(need)]), `cấp gas ${n}`, { maxGas: 20_000 });
  }
}

async function create() {
  const local = localWallet();
  const st = readStore();
  for (const n of COUNCIL) if (!st[n]) die(`thiếu ví ${n} (chạy wallets --go)`);
  const owners = COUNCIL.map((n) => pad64(st[n].address));
  if (chain.env.COUNCIL_ADDRESS && !opt("--force-new")) {
    const ex = pad64(chain.env.COUNCIL_ADDRESS);
    if (await chain.account(ex)) blocked(`${ENV} đã có COUNCIL_ADDRESS=${ex} và tài khoản đó tồn tại; muốn tạo hội đồng mới thì thêm --force-new`);
  }
  const predicted = pad64(await first(MA + "get_next_multisig_account_address", [local.address]));
  if (await chain.account(predicted)) blocked(`địa chỉ dự đoán ${predicted} đã tồn tại (multisig phải là địa chỉ mới)`);
  console.log(`bootstrapper (ví local): ${local.address}\n  chủ sở hữu: ${owners.join(", ")}  ngưỡng ${THRESHOLD}/${owners.length}\n  địa chỉ multisig dự đoán: ${predicted}`);
  for (const o of owners) console.log(`  số dư ${short(o)}: ${moves(await chain.balance(o))} APT`);
  const r = await doTx(local, entryPayload(MA + "create_with_owners_then_remove_bootstrapper", [owners, String(THRESHOLD), [], []]), "tạo multisig");
  if (!r) { console.log(`(khô) khi --go sẽ ghi COUNCIL_ADDRESS=${predicted} vào ${ENV}`); return; }
  if (!(await chain.account(predicted))) blocked(`giao dịch thành công nhưng tài khoản ${predicted} không xuất hiện`);
  const ownersOn = (await first(MA + "owners", [predicted])).map(pad64).sort();
  const th = Number(await first(MA + "num_signatures_required", [predicted]));
  if (JSON.stringify(ownersOn) !== JSON.stringify([...owners].sort()) || th !== THRESHOLD) blocked(`multisig sai cấu hình: owners=${ownersOn.join(",")} ngưỡng=${th}`);
  setEnvVar(resolve(ENV), "COUNCIL_ADDRESS", predicted);
  console.log(`  đã kiểm: owners khớp, ngưỡng ${th}; ghi COUNCIL_ADDRESS=${predicted} vào ${ENV}`);
}

async function status() {
  const tryv = async (label, f) => { try { console.log(`  ${label.padEnd(26)}${await f()}`); } catch (e) { console.log(`  ${label.padEnd(26)}(lỗi: ${String(e.message).slice(0, 100)})`); } };
  console.log("== trạng thái (chỉ đọc) ==");
  await tryv("get_root_admin", rootAdmin);
  await tryv("get_pending_root", async () => pad64(await first(fn("authority", "get_pending_root"), [])));
  await tryv("ObjectCore.owner", objectOwner);
  await tryv("upgrade_number", upgradeNumber);
  const a = opt("--multisig") ?? chain.env.COUNCIL_ADDRESS;
  if (!a) { console.log("  COUNCIL_ADDRESS           (chưa có)"); return; }
  const ms = pad64(a);
  console.log(`  hội đồng                  ${ms}`);
  await tryv("owners", async () => (await first(MA + "owners", [ms])).map(pad64).join(", "));
  await tryv("ngưỡng", async () => await first(MA + "num_signatures_required", [ms]));
  await tryv("last_resolved/next_seq", async () => `${await first(MA + "last_resolved_sequence_number", [ms])} / ${await first(MA + "next_sequence_number", [ms])}`);
  await tryv("số dư hội đồng", async () => `${moves(await chain.balance(ms))} APT`);
  const st = readStore();
  for (const n of COUNCIL) if (st[n]) await tryv(`số dư ${n}`, async () => `${moves(await chain.balance(pad64(st[n].address)))} APT`);
  await tryv("số dư ví local", async () => `${moves(await chain.balance(localWallet().address))} APT`);
}

async function proposeRoot() {
  const ms = msAddr();
  const local = localWallet();
  const cur = await rootAdmin();
  if (cur !== local.address) blocked(`root hiện tại ${cur} không phải ví local ${local.address}`);
  console.log(`root ${short(cur)} đề cử hội đồng ${ms}`);
  const r = await doTx(local, entryPayload(fn("authority", "propose_root"), [ms]), "propose_root");
  if (!r) return;
  const p = pad64(await first(fn("authority", "get_pending_root"), []));
  if (p !== ms) blocked(`get_pending_root=${p}, mong đợi ${ms}`);
  console.log(`  đã kiểm: get_pending_root = hội đồng`);
}

async function acceptRoot() {
  const ms = msAddr();
  const pend = pad64(await first(fn("authority", "get_pending_root"), []));
  if (pend !== ms) blocked(`get_pending_root=${pend}, không phải hội đồng ${ms} (chạy propose-root --go trước)`);
  const r = await viaCouncil(ms, entryPayload(fn("authority", "accept_root"), []), "accept_root");
  if (!r) return;
  const now = await rootAdmin();
  if (now !== ms) blocked(`sau accept_root, get_root_admin=${now}, mong đợi ${ms}`);
  console.log(`  đã kiểm: get_root_admin = hội đồng`);
}

async function transferObject() {
  const ms = msAddr();
  const local = localWallet();
  const own = await objectOwner();
  if (own === ms) { console.log("object đã thuộc hội đồng"); return; }
  if (own !== local.address) blocked(`chủ object hiện tại ${own} không phải ví local ${local.address}`);
  console.log(`object ${PKG}: ${short(own)} -> hội đồng ${short(ms)}`);
  // Mô phỏng trước (doTx dừng nếu abort); abort tại đây nghĩa là không chuyển được => báo, không gửi.
  const r = await doTx(local, entryPayload("0x1::object::transfer", [PKG, ms], [CORE]), "object::transfer");
  if (!r) return;
  const now = await objectOwner();
  if (now !== ms) blocked(`sau chuyển, ObjectCore.owner=${now}, mong đợi ${ms}`);
  console.log(`  đã kiểm: ObjectCore.owner = hội đồng`);
}

async function upgradeNoop() {
  const ms = msAddr();
  const own = await objectOwner();
  if (own !== ms) blocked(`chủ object ${own} không phải hội đồng ${ms} (chạy transfer-object --go trước)`);
  const n0 = await upgradeNumber();
  const local = localWallet();
  const rootAdm = pad64(opt("--root-admin") ?? local.address);
  const dir = mkdtempSync(join(tmpdir(), "council-"));
  let meta, code;
  try {
    console.log(`build payload: vnu=${PKG}, root_admin=${rootAdm}`);
    execFileSync(opt("--cli", "aptos"), ["move", "build-publish-payload", "--skip-fetch-latest-git-deps", "--named-addresses", `vnu=${PKG},root_admin=${rootAdm}`,
      "--included-artifacts", "none", "--json-output-file", join(dir, "payload.json")], { cwd: join(REPO, "contracts-v2"), stdio: ["ignore", "inherit", "inherit"] });
    const j = JSON.parse(readFileSync(join(dir, "payload.json"), "utf8"));
    meta = j.args?.[0]?.value; code = j.args?.[1]?.value;
  } finally { rmSync(dir, { recursive: true, force: true }); }
  if (typeof meta !== "string" || !Array.isArray(code) || !code.length) blocked("payload build-publish-payload không có dạng [metadata, [code…]]");
  console.log(`  metadata ${(meta.length - 2) / 2} byte, ${code.length} module, tổng code ${code.reduce((s, m) => s + (m.length - 2) / 2, 0)} byte; upgrade_number hiện tại ${n0}`);
  const inner = entryPayload("0x1::object_code_deployment::upgrade", [meta, code, PKG]);
  const r = await viaCouncil(ms, inner, "upgrade (không đổi)", { withHash: true, maxGas: 2_000_000 });
  if (!r) return;
  const n1 = await upgradeNumber();
  if (n1 !== n0 + 1) blocked(`upgrade_number ${n0} -> ${n1}, mong đợi ${n0 + 1}`);
  console.log(`  đã kiểm: upgrade_number ${n0} -> ${n1}`);
}

try {
  await { wallets, fund, create, status, "propose-root": proposeRoot, "accept-root": acceptRoot, "transfer-object": transferObject, "upgrade-noop": upgradeNoop }[cmd]();
} catch (e) {
  die(String(e.message ?? e).slice(0, 600));
}
