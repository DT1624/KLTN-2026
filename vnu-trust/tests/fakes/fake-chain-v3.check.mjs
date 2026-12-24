// Tu kiem fullnode gia v3: doi chieu TUNG view / giao dich cua fake voi JSON that trong tests/fixtures/{v3-chain,multisig}.
//   cd tests && node fakes/fake-chain-v3.check.mjs        (hoac ./scripts/test.sh --only static/fake-chain-v3)
// - Kich ban 1: dung lai "the gioi" world.json (cung dia chi, goc) bang cac thao tac, doi chieu moi giao dich co fixture
//   (payload, vm_status, su kien) va moi view (cau truc + gia tri, tru truong thoi gian/so thu tu/gas).
// - Kich ban 2: da chu ky (00..32) tren goi cu 0x4d18.. de so BYTE payload de xuat.
// - Ca do: lam hong mot dang truong thi bo so sanh PHAI do (kiem co rang), ca o muc so sanh lan o muc fake co y sai (mutant).
import { readFileSync, readdirSync } from "node:fs";
import { startFakeChain, hexOf } from "./fake-chain-v3.mjs";

const FX = new URL("../fixtures/", import.meta.url);
const jf = (d, f) => JSON.parse(readFileSync(new URL(`${d}/${f}`, FX), "utf8"));
const W = jf("v3-chain", "world.json").response;
const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "  PASS" : "  FAIL"}  ${name}${detail ? "  -> " + detail : ""}`); };

// ---------- so sanh ----------
const TIME = /(^|_)at$|^timestamp$|^creation_time_secs$|^hash$|^sequence_number$|^gas_used$|^expiration_timestamp_secs$|^version$|_hash$|^signature$|^public_key$|^amount$|^store$|_units$|_octas$|^changes$/;
const cls = (v) => v === null ? "null" : Array.isArray(v) ? "array" : typeof v === "string" ? (/^0x[0-9a-fA-F]*$/.test(v) ? "hex" : /^\d+$/.test(v) ? "u64str" : "str") : typeof v;
// mode "value": bang nhau (tru khoa thoi gian / ignorePaths); mode "shape": chi cung loai.
function cmp(exp, got, path, o, diffs, depth = 0) {
  if (o.ignorePaths?.has(path)) return;
  const ce = cls(exp), cg = cls(got);
  if (ce !== cg && !(ce === "hex" && cg === "u64str" && false)) { diffs.push(`${path}: loai ${ce} != ${cg} (${JSON.stringify(exp)?.slice(0, 40)} vs ${JSON.stringify(got)?.slice(0, 40)})`); return; }
  if (ce === "array") {
    if (o.mode === "shape") { if (exp.length && got.length) got.forEach((g, i) => cmp(exp[0], g, `${path}[${i}]`, o, diffs, depth + 1)); return; }
    if (exp.length !== got.length) { diffs.push(`${path}: do dai ${exp.length} != ${got.length}`); return; }
    exp.forEach((e, i) => cmp(e, got[i], `${path}[${i}]`, o, diffs, depth + 1)); return;
  }
  if (ce === "object") {
    const ke = Object.keys(exp).sort(), kg = Object.keys(got).sort();
    if (ke.join() !== kg.join()) { diffs.push(`${path}: khoa khac (thieu ${ke.filter((k) => !kg.includes(k))}; thua ${kg.filter((k) => !ke.includes(k))})`); }
    for (const k of ke) if (k in got) { if (o.mode !== "shape" && TIME.test(k) && !(o.keepKeys?.has(k))) { if (cls(exp[k]) !== cls(got[k])) diffs.push(`${path}.${k}: loai ${cls(exp[k])} != ${cls(got[k])}`); continue; } cmp(exp[k], got[k], `${path}.${k}`, o, diffs, depth + 1); }
    return;
  }
  if (o.mode !== "shape" && exp !== got) diffs.push(`${path}: ${JSON.stringify(exp)} != ${JSON.stringify(got)}`);
}
const isFee = (e) => /^0x1::(fungible_asset|transaction_fee)::/.test(e.type);
function cmpTx(fx, t) {
  const d = []; const f = fx.response;
  const ek = Object.keys(f).sort().join(), gk = Object.keys(t).sort().join();
  if (ek !== gk) d.push(`khoa cap tren khac: ${ek} vs ${gk}`);
  for (const k of ["success", "vm_status", "sender", "type"]) if (f[k] !== t[k]) d.push(`${k}: ${JSON.stringify(f[k])} != ${JSON.stringify(t[k])}`);
  for (const k of ["version", "sequence_number", "gas_used", "timestamp", "max_gas_amount", "gas_unit_price", "expiration_timestamp_secs", "hash", "state_change_hash", "event_root_hash", "accumulator_root_hash"])
    if (cls(f[k]) !== cls(t[k])) d.push(`${k}: loai ${cls(f[k])} != ${cls(t[k])}`);
  for (const k of ["state_checkpoint_hash", "replay_protection_nonce"]) if (f[k] !== t[k]) d.push(`${k}`);
  cmp(f.signature, t.signature, "$.signature", { mode: "shape" }, d);
  cmp(f.payload, t.payload, "$.payload", { mode: "value", keepKeys: new Set(["sequence_number"]) }, d);
  const fe = f.events.filter((e) => !isFee(e)), ge = t.events.filter((e) => !isFee(e));
  if (fe.length !== ge.length) d.push(`so su kien ${fe.length} != ${ge.length}: ${ge.map((e) => e.type)}`);
  fe.forEach((e, i) => { if (!ge[i]) return; if (e.type !== ge[i].type) d.push(`su kien[${i}] type ${e.type} != ${ge[i].type}`); cmp(e.data, ge[i].data, `$.events[${i}].data`, { mode: "value", keepKeys: new Set(["sequence_number", "amount"]) }, d); cmp({ ...e, data: 0 }, { ...ge[i], data: 0 }, `$.events[${i}]`, { mode: "shape" }, d); });
  const ff = f.events.filter(isFee).map((e) => e.type).join(), gf = t.events.filter(isFee).map((e) => e.type).join();
  if (ff !== gf) d.push(`su kien phi: ${ff} != ${gf}`);
  t.events.filter(isFee).forEach((e, i) => cmp(f.events.filter(isFee)[i].data, e.data, `$.fee[${i}]`, { mode: "shape" }, d));
  return d;
}
const viewCall = async (chain, fn, args) => { const r = await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: `${chain.C}::${fn}`, arguments: args }) }); return { status: r.status, body: await r.json() }; };
const normMsg = (m) => String(m).replace(/0x[0-9a-f]{40,64}/g, "PKG").replace(/address: [0-9a-f]{40,64}/g, "address: PKG").replace(/offset \d+/g, "offset N").replace(/FunctionDefinitionIndex\(\d+\)/g, "FDI(N)").replace(/, \d+\)/g, ", N)").replace(/stack_trace: \[.*?\]\) \}/, "stack_trace: T })");
const ID = W; // ten -> dia chi
const A = (n) => W[n];
const R = W.roots;
const CID = "0x6261666b72656963656366663365626a67746d6d693264646d7173347974727377616e34347971686d6f63746578796f7a656e797a7a6f66636f6d";
const H07 = "0x" + "07".repeat(32), H09 = "0x" + "09".repeat(32), H08 = "0x" + "08".repeat(32);
const DIDHEX = (a) => hexOf("did:vnu:" + a);

// ---------- kich ban 1 ----------
async function scenario1(chain, name, txFx) {
  const diffs = []; const note = (label, d) => { for (const x of d) diffs.push(`${label}: ${x}`); };
  const who = { root: A("root"), admin1: A("admin1"), issuer1: A("issuer1") };
  const t = (sender, fn, args, fxName) => {
    const h = chain.tx(sender, fn, args);
    if (fxName) { const fx = jf("v3-chain", `tx-${fxName}.json`); if (txFx) note(`tx-${fxName}`, cmpTx(fx, chain.txs.get(h))); }
    return h;
  };
  // DID theo thu tu id (xem view-get_dids_paginated: admin1, admin2, admin3, cha, issuer1; holder = id 8)
  for (const n of ["admin1", "admin2_suspended", "admin3", "issuer_cha", "issuer1", "issuer2_suspended", "issuer3_cua_so", "issuer_con", "holder"])
    t(A(n), "did_registry::register_did", [DIDHEX(A(n)), CID, H07]);
  for (const n of ["admin1", "admin2_suspended", "admin3"]) t(A("root"), "authority::grant_admin", [A(n)]);
  t(A("root"), "authority::approve_issuer", [A("issuer1"), "3", "0x", "0x", "0"], "approve_issuer");
  t(A("root"), "authority::approve_issuer", [A("issuer2_suspended"), "3", "0x", "0x", "0"]);
  t(A("root"), "authority::approve_issuer", [A("issuer_cha"), "33", CID, H08, "0"]);
  t(A("root"), "authority::approve_issuer", [A("issuer3_cua_so"), "3", "0x", "0x", "0"]);
  t(A("issuer_cha"), "authority::approve_issuer", [A("issuer_con"), "1", CID, H09, "0"]);
  t(A("root"), "authority::suspend_admin", [A("admin2_suspended"), 0], "suspend_admin");
  t(A("root"), "authority::suspend_admin", [A("admin3"), 0]);
  t(A("root"), "authority::reactivate_admin", [A("admin3"), 0], "reactivate_admin");
  t(A("admin1"), "authority::suspend_issuer", [A("issuer2_suspended"), 0], "suspend_issuer");
  const i1 = A("issuer1");
  t(i1, "vc_anchor::anchor_batch", [R.b1_thu_hoi_tam_ngung_tam_giu, "1", "0", "4"], "anchor_batch");
  t(i1, "vc_anchor::anchor_batch", [R.b2, "1", "4", "3"]);
  t(i1, "status_list::suspend_one", [i1, "1", 0], "suspend_one");
  t(i1, "status_list::revoke_one", [i1, "0", 0], "revoke_one");
  t(i1, "status_list::suspend_one", [i1, "2", 0]);
  t(A("root"), "status_list::reinstate_one", [i1, "2", 0], "reinstate_one");
  t(i1, "status_list::revoke_many", [i1, ["0", "3", "9999"], 0], "revoke_many");
  t(i1, "vc_anchor::reissue", [R.b4_cap_lai, "1", "7", i1, "2"], "reissue");
  t(i1, "vc_anchor::anchor_batch", [R.b5_da_thu_hoi, "1", "8", "2"]);
  t(A("root"), "vc_anchor::revoke_root", [R.b5_da_thu_hoi, 0], "revoke_root");
  t(A("issuer_con"), "vc_anchor::anchor_batch", [R.b3_don_vi_con, "1", "0", "2"]);
  t(A("admin1"), "root_hold::suspend_root", [R.b1_thu_hoi_tam_ngung_tam_giu, 0]);
  t(A("admin1"), "status_list::revoke_one", [i1, "5", 0], "error-admin-revoke-one-3025");
  t(i1, "vc_anchor::anchor_batch", ["0xc26d952cbe69d5d32b39373e76a8a72ea5f8b4d3f1df953a79051acbd89cd40c", "1", "0", "1"], "error-start-mismatch-3033");
  t(A("admin1"), "trust_window::add_window", [A("issuer3_cua_so"), "0", "0", 0]);
  t(A("admin1"), "trust_window::add_window", [A("issuer3_cua_so"), "0", "0", 0]);
  t(A("admin1"), "trust_window::add_window", [A("issuer3_cua_so"), "0", "0", 0], "error-add-window-admin-third-1036");

  // view
  const viewDiffs = [];
  const skipFx = new Set(["world.json"]);
  // Cac fixture key_history phu thuoc trang thai rieng (doi khoa that, dia chi multisig that) khong co trong "the gioi" cua world.json:
  // chung duoc phat lai o scenarioKeys() (so luong duoc kiem de khong bo sot im lang).
  const fixtures = readdirSync(new URL("v3-chain/", FX)).filter((f) => f.startsWith("view-") && !KEY_STATE_FX.test(f));
  let n = 0;
  for (const f of fixtures) {
    const fx = jf("v3-chain", f); const r = await viewCall(chain, fx.request.function, fx.request.arguments); n++;
    const d = [];
    if (r.status !== fx.http_status) d.push(`http ${fx.http_status} != ${r.status}: ${JSON.stringify(r.body).slice(0, 200)}`);
    else if (fx.http_status === 200) {
      const ig = new Set(); if (/get_list_meta|get_root\.json|get_root-khong/.test(f)) ig.add("$[5]");
      if (/get_list_meta/.test(f)) ig.add("$[5]");
      cmp(fx.response, r.body, "$", { mode: "value", ignorePaths: ig, keepKeys: new Set(["version", "hash"]) }, d);
    } else {
      cmp(fx.response, r.body, "$", { mode: "shape" }, d);
      if (normMsg(fx.response.message) !== normMsg(r.body.message)) d.push(`message khac sau chuan hoa:\n      that: ${normMsg(fx.response.message)}\n      fake: ${normMsg(r.body.message)}`);
    }
    for (const x of d) viewDiffs.push(`${f}: ${x}`);
  }
  return { diffs, viewDiffs, views: n };
}

const KEY_STATE_FX = /^view-(check_key_at|find_owner_by_key|get_key_history|get_current_key)-.*(sau-doi|luc-doi|multisig)/;
// ---------- kich ban 3: key_history sau DOI KHOA that + dia chi multisig that (P4: JSON do bang gas-v3.mjs keys tren localnet) ----------
async function scenarioKeys() {
  const names = readdirSync(new URL("v3-chain/", FX)).filter((f) => KEY_STATE_FX.test(f));
  const d = [];
  const hist = jf("v3-chain", "view-get_key_history-sau-doi-khoa.json");
  const a = hist.request.arguments[0], [p0, p1] = hist.response[0];
  const msFx = jf("v3-chain", "view-get_key_history-dia-chi-multisig.json").request.arguments[0];
  const chain = await startFakeChain({ contract: W.package, root: W.root });
  chain.tx(a, "did_registry::register_did", [DIDHEX(a), CID, H07]);
  const h = chain.tx(a, "key_history::rotate_key", [p0.public_key, p1.public_key, "0x", "0x"]);
  if (chain.txs.get(h)?.success !== true) d.push("rotate_key (fake) hong: " + chain.txs.get(h)?.vm_status);
  const ks = chain.world.keys.get(a); ks[0].to = Number(p0.to); ks[1].from = Number(p1.from); // dung dung moc thoi gian that
  const ms = chain.createMultisig({ owners: [W.admin1, W.admin3], threshold: 2 });
  for (const f of names) {
    const fx = jf("v3-chain", f);
    const args = fx.request.arguments.map((x) => x === msFx ? ms : x);
    const r = await viewCall(chain, fx.request.function, args);
    const dd = [];
    if (r.status !== fx.http_status) dd.push(`http ${fx.http_status} != ${r.status}`);
    else cmp(fx.response, r.body, "$", { mode: "value" }, dd);
    for (const x of dd) d.push(`${f}: ${x}`);
  }
  await chain.close();
  return { d, n: names.length };
}

// ---------- kich ban 2 (da chu ky) ----------
async function scenario2() {
  const M = (n) => jf("multisig", n);
  const ev1 = M("04-execute-accept-root.json").events.find((e) => /RootTransferred/.test(e.type));
  const pkg = ev1.type.split("::")[0];
  const o1 = M("00-create-with-owners.json").sender;
  const [o2, o3] = M("00-create-with-owners.json").payload.arguments[0];
  const ms = M("01-create-transaction-accept-root.json").payload.arguments[0];
  const rootOld = ev1.data.from;
  const chain = await startFakeChain({ contract: pkg, root: rootOld });
  const d = []; const note = (l, x) => x.forEach((y) => d.push(`${l}: ${y}`));
  const sub = (sender, payload, fx) => { const r = chain.submit(sender, payload); if (fx && r.accepted) note(fx, cmpTx({ response: M(fx) }, chain.txs.get(r.hash))); return r; };
  const entry = (fn, args) => ({ type: "entry_function_payload", function: fn, type_arguments: [], arguments: args });
  sub(o1, M("00-create-with-owners.json").payload, "00-create-with-owners.json");
  chain.createMultisig({ address: ms, owners: [o2, o3, o1], threshold: 2 });
  const owners = await (await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: "0x1::multisig_account::owners", arguments: [ms] }) })).json();
  if (JSON.stringify(owners) !== JSON.stringify([[o2, o3, o1].map((a) => a)])) d.push(`view owners: ${JSON.stringify(owners)}`);
  const nsr = await (await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: "0x1::multisig_account::num_signatures_required", arguments: [ms] }) })).json();
  if (JSON.stringify(nsr) !== '["2"]') d.push(`num_signatures_required: ${JSON.stringify(nsr)}`);
  // dia chi KHONG phai multisig: dung 400 + body that cua fixture 40 (ca 0 = owners, ca 1 = num_signatures_required, ca 2 = dia chi khac)
  const F40 = M("40-view-owners-not-multisig.json").cases;
  for (const [i, fn] of [[0, "owners"], [1, "num_signatures_required"]]) {
    const addr = F40[i].request.arguments[0];
    const r = await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: `0x1::multisig_account::${fn}`, arguments: [addr] }) });
    const got = await r.text();
    if (r.status !== F40[i].http_status || got !== F40[i].response_text) d.push(`view ${fn} tren dia chi khong phai multisig: ${r.status} ${got.slice(0, 200)} != ${F40[i].http_status} ${F40[i].response_text.slice(0, 200)}`);
  }
  { // dia chi khac (ca 2): thong diep nhac dung dia chi 64 hex khong 0x da hoi, dia chi rut gon van duoc dem 0
    const r = await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: "0x1::multisig_account::owners", arguments: [F40[2].request.arguments[0]] }) });
    const got = await r.text();
    if (r.status !== F40[2].http_status || got !== F40[2].response_text) d.push(`view owners dia chi khac: ${got.slice(0, 200)} != ${F40[2].response_text.slice(0, 200)}`);
    const r2 = await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: "0x1::multisig_account::owners", arguments: ["0xabcde"] }) });
    if (await r2.text() !== F40[2].response_text) d.push("dia chi rut gon 0xabcde khong duoc chuan hoa 64 hex trong thong diep");
  }
  chain.tx(rootOld, "authority::propose_root", [ms]);
  const acc = M("01-create-transaction-accept-root.json").payload.arguments[1];
  if (chain.bcsEntry("authority::accept_root", []) !== acc) d.push(`BCS accept_root: ${chain.bcsEntry("authority::accept_root", [])} != ${acc}`);
  const grantHex = (a) => chain.bcsEntry("authority::grant_admin", [a]);
  if (grantHex("0x5d93e26644fffbe567e19d6f10967844338947d516184bcc4b39517a3f70bd16") !== M("10-create-transaction-grant-admin-no-did.json").payload.arguments[1]) d.push("BCS grant_admin khac fixture 10");
  sub(o1, M("01-create-transaction-accept-root.json").payload, "01-create-transaction-accept-root.json");
  const pend = await (await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: "0x1::multisig_account::get_pending_transactions", arguments: [ms] }) })).json();
  note("02-view-pending", (() => { const x = []; cmp(M("02-view-pending-transactions.json"), pend, "$", { mode: "value" }, x); return x; })());
  sub(o2, M("03-approve-transaction.json").payload, "03-approve-transaction.json");
  sub(o3, { type: "multisig_payload", multisig_address: ms }, "04-execute-accept-root.json");
  const rt = await (await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: `${chain.C}::authority::get_root_admin`, arguments: [] }) })).json();
  if (rt[0] !== ms) d.push(`root sau accept_root = ${rt[0]} != ${ms}`);
  sub(o1, M("10-create-transaction-grant-admin-no-did.json").payload);
  sub(o3, { type: "multisig_payload", multisig_address: ms }, "12-execute-grant-admin-no-did.json");
  // de xuat A (1 phieu cua o1)
  const gA = "0x1f7107e028059a6a26ed0a2a3397a749c7c12e44a45358ae66cbdf318186c3c4";
  sub(o1, entry("0x1::multisig_account::create_transaction", [ms, grantHex(gA)]));
  const e21 = sub(o1, { type: "multisig_payload", multisig_address: ms });
  if (e21.accepted !== false || JSON.stringify(e21.body) !== JSON.stringify(M("21-error-execute-not-enough-votes.json").body)) d.push(`21: ${JSON.stringify(e21)}`);
  const outsider = "0xba449da5ba702c1eb999926c93a482db1203a49df1ad3120c7d6b87b73f99fd4";
  const e22 = sub(outsider, { type: "multisig_payload", multisig_address: ms });
  if (e22.accepted !== false || JSON.stringify(e22.body) !== JSON.stringify(M("22-error-execute-by-non-owner.json").body)) d.push(`22: ${JSON.stringify(e22)}`);
  const e20 = sub(outsider, entry("0x1::multisig_account::approve_transaction", [ms, "3"]));
  if (chain.txs.get(e20.hash).vm_status !== M("20-error-approve-by-non-owner.json").vm_status || chain.txs.get(e20.hash).success !== false) d.push(`20: ${chain.txs.get(e20.hash).vm_status}`);
  const e23 = sub(o1, entry("0x1::multisig_account::approve_transaction", [ms, "3"]));
  const t23 = chain.txs.get(e23.hash); const f23 = M("23-approve-twice-by-same-owner.json");
  if (t23.success !== f23.success || t23.vm_status !== f23.vm_status) d.push("23");
  sub(o2, entry("0x1::multisig_account::approve_transaction", [ms, "3"]));
  sub(o3, M("31-execute-with-explicit-payload.json").payload, "31-execute-with-explicit-payload.json");
  // B: payload tuong minh khac de xuat
  sub(o1, entry("0x1::multisig_account::create_transaction", [ms, grantHex(gA)]));
  sub(o2, entry("0x1::multisig_account::approve_transaction", [ms, "4"]));
  const e32 = sub(o3, { type: "multisig_payload", multisig_address: ms, transaction_payload: entry(`${pkg}::authority::propose_root`, [gA]) });
  if (e32.accepted !== false || JSON.stringify(e32.body) !== JSON.stringify(M("32-execute-explicit-payload-mismatch.json").body)) d.push(`32: ${JSON.stringify(e32)}`);
  // HTTP: nop sai qua POST /v1/transactions -> 400 vm_error
  const http = await fetch(chain.base + "/transactions", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ sender: outsider, payload: { type: "multisig_payload", multisig_address: ms } }) });
  const hb = await http.json();
  if (http.status !== 400 || JSON.stringify(hb) !== JSON.stringify(M("22-error-execute-by-non-owner.json").body)) d.push(`HTTP POST /transactions: ${http.status} ${JSON.stringify(hb)}`);
  await chain.close();
  return d;
}

// ---------- chay ----------
const main = async () => {
  const chain = await startFakeChain({ contract: W.package, root: W.root });
  const s1 = await scenario1(chain, "that", true);
  check(`kich ban 1: ${s1.diffs.length === 0 ? "moi giao dich co fixture khop (payload, vm_status, su kien)" : "giao dich lech"}`, s1.diffs.length === 0, s1.diffs.slice(0, 12).join("\n      "));
  check(`kich ban 1: ${s1.views} view khop fixture that (cau truc + gia tri, tru truong thoi gian)`, s1.viewDiffs.length === 0, s1.viewDiffs.slice(0, 12).join("\n      "));
  const d2 = await scenario2();
  check("kich ban 2 (da chu ky 00..32): giao dich, su kien, view, loi 400 vm_error khop fixture", d2.length === 0, d2.slice(0, 12).join("\n      "));

  const sk = await scenarioKeys();
  check(`kich ban 3: ${sk.n} view key_history sau doi khoa that / dia chi multisig that khop fixture (gom get_current_key multisig = state 2)`, sk.d.length === 0 && sk.n === 13, sk.d.slice(0, 12).join("\n      "));

  // view khong ton tai -> chuoi that
  const miss = await viewCall(chain, "authority::get_admins", []);
  check("view v2 da bo (get_admins) -> 400 'could not find view function by' (chuoi THAT cua Aptos testnet; Movement tra 'entry function')", miss.status === 400 && /^could not find view function by 0x[0-9a-f]+::authority::get_admins$/.test(miss.body.message) && miss.body.error_code === "invalid_input");
  const modMiss = await (await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: "0x9ef9::verifier_view::get_overview", arguments: [] }) })).json();
  check("goi khac -> 'Module ModuleId {...} can't be found'", /^Module ModuleId \{ address: 9ef9, name: Identifier\("verifier_view"\) \} can't be found$/.test(modMiss.message));
  const big = await viewCall(chain, "verifier_view::get_batch_status", [Array(65).fill(R.b2)]);
  check("get_batch_status 65 goc -> abort 4005 (dang that)", big.status === 400 && /sub_status: Some\(4005\)/.test(big.body.message) && /Identifier\("verifier_view"\)/.test(big.body.message));
  const bundle17 = await viewCall(chain, "verifier_view::get_verify_bundle_multi", [A("holder"), Array(17).fill(R.b2)]);
  check("get_verify_bundle_multi 17 goc -> abort 4005", bundle17.status === 400 && /Some\(4005\)/.test(bundle17.body.message));
  const sl = await viewCall(chain, "status_list::get_status_list", [A("issuer1"), 1]);
  check("get_status_list: 16384 byte, bit tam ngung chi so 1 = 0x40", sl.status === 200 && sl.body[0].length === 2 + 2 * 16384 && sl.body[0].slice(2, 4) === "40");
  const sl2 = await viewCall(chain, "status_list::get_status_list", [A("issuer1"), 2]);
  check("get_status_list purpose 2 -> abort 3023", sl2.status === 400 && /Some\(3023\)/.test(sl2.body.message));
  const ov = chain.world; // moi lo/vai tro dung nguyen
  check("trang thai: next_index issuer1 = 10, roster_version tong = 23 (nhu fixture)", ov.lists.get(A("issuer1")).next_index === 10 && (ov.authRoster + ov.didRoster + ov.twRoster) === 23);
  // dem loi goi
  chain.resetCalls(); await viewCall(chain, "verifier_view::get_roles", [[A("admin1"), A("issuer1")]]); await viewCall(chain, "verifier_view::get_roles", [[A("admin1")]]);
  check("state.calls dem theo ten view", chain.state.calls.get("get_roles") === 2);
  chain.setRateLimit("get_overview", { left: 1, status: 429, retryAfter: 1 });
  const rl = await fetch(chain.base + "/view", { method: "POST", body: JSON.stringify({ function: `${chain.C}::verifier_view::get_overview`, arguments: [] }) });
  check("gioi han toc do 429 + retry-after", rl.status === 429 && rl.headers.get("retry-after") === "1");
  // aborts khong de lai he qua (nguyen tu)
  const before = JSON.stringify([...chain.world.lists.get(A("issuer1")).revoked]);
  const h = chain.tx(A("admin1"), "status_list::revoke_one", [A("issuer1"), "5", 0]);
  check("abort -> success:false, vm_status dang that, trang thai khong doi", chain.txs.get(h).success === false && /^Move abort in 0x[0-9a-f]+::status_list: 0xbd1$/.test(chain.txs.get(h).vm_status) && before === JSON.stringify([...chain.world.lists.get(A("issuer1")).revoked]));

  // ---- key_history: find_owner_by_key / check_key_at (CHUA co JSON that: dang tra ve SUY RA tu contracts-v2/sources/key_history.move; P4 do lai) ----
  {
    const { sha3_256 } = await import("node:crypto").then((c) => ({ sha3_256: (b) => c.createHash("sha3-256").update(b).digest() }));
    const pk = "0x" + "07".repeat(32), native = "0x" + sha3_256(Buffer.concat([Buffer.from("07".repeat(32), "hex"), Buffer.from([0])])).toString("hex");
    const ms = "0x" + "ab".repeat(32); // dia chi multisig: khong co lich su khoa
    const f = await viewCall(chain, "key_history::find_owner_by_key", [pk]);
    check("key_history::find_owner_by_key (khoa chua tung doi): [false, dia chi suy ra tu khoa, true] theo Move", f.status === 200 && f.body[0] === false && f.body[1].replace(/^0x0*/, "") === native.replace(/^0x0*/, "") && f.body[2] === true, JSON.stringify(f.body));
    const bad = await viewCall(chain, "key_history::find_owner_by_key", ["0x1234"]);
    check("find_owner_by_key khoa sai do dai ⇒ abort 2020 (E_KEY_WRONG_LENGTH) nhu Move", bad.status === 400 && /2020|0x7e4/.test(JSON.stringify(bad.body)), JSON.stringify(bad.body).slice(0, 160));
    const c1 = await viewCall(chain, "key_history::check_key_at", [native, pk, "1700000000"]);
    check("check_key_at: khoa suy ra dung dia chi, chua doi khoa ⇒ 1 (KEY_YES)", c1.status === 200 && c1.body[0] === 1, JSON.stringify(c1.body));
    const c2 = await viewCall(chain, "key_history::check_key_at", [native, "0x" + "08".repeat(32), "1700000000"]);
    check("check_key_at: khoa khac ⇒ 0 (KEY_NO); khoa sai do dai ⇒ 0, khong abort", c2.body[0] === 0 && (await viewCall(chain, "key_history::check_key_at", [native, "0x12", "1"])).body[0] === 0, JSON.stringify(c2.body));
    const h = await viewCall(chain, "key_history::get_key_history", [ms]);
    const cur = await viewCall(chain, "key_history::get_current_key", [ms]);
    check("dia chi multisig (khong co lich su, khong co khoa): get_key_history = [] (KHONG abort), get_current_key = state 0 (NATIVE) khi chua co tai khoan nao (auth = chinh dia chi; multisig THAT thi state 2, xem kich ban 3)", h.status === 200 && JSON.stringify(h.body) === "[[]]" && cur.status === 200 && cur.body[0] === 0, JSON.stringify([h.body, cur.body]));
  }
  // ---- key_history sau khi DOI KHOA (rotate_key cua fake: khong kiem chu ky chung minh): find_owner_by_key / check_key_at theo lich su ----
  {
    const who = A("issuer1"), oldk = "0x" + "21".repeat(32), newk = "0x" + "22".repeat(32);
    const h0 = chain.tx(who, "key_history::rotate_key", [oldk, newk, "0x", "0x"]);
    check("rotate_key (fake) thanh cong de co lich su khoa", chain.txs.get(h0)?.success === true, chain.txs.get(h0)?.vm_status);
    const sh = (await viewCall(chain, "key_history::get_key_history", [who])).body[0];
    const tOld = Number(sh[0].from) + 1, tNew = Number(sh[1].from) + 1;
    const fo = await viewCall(chain, "key_history::find_owner_by_key", [newk]), fo2 = await viewCall(chain, "key_history::find_owner_by_key", [oldk]);
    check("find_owner_by_key sau doi khoa: khoa MOI => [true, chu, true]; khoa CU => [true, chu, false] (khong con dieu khien), theo Move", fo.body[0] === true && fo.body[1].replace(/^0x0*/, "") === who.replace(/^0x0*/, "") && fo.body[2] === true && fo2.body[0] === true && fo2.body[1].replace(/^0x0*/, "") === who.replace(/^0x0*/, "") && fo2.body[2] === false, JSON.stringify([fo.body, fo2.body]));
    const cn = (await viewCall(chain, "key_history::check_key_at", [who, newk, String(tNew)])).body[0], co = (await viewCall(chain, "key_history::check_key_at", [who, oldk, String(tOld)])).body[0];
    const cx = (await viewCall(chain, "key_history::check_key_at", [who, oldk, String(tNew + 1000)])).body[0], cw = (await viewCall(chain, "key_history::check_key_at", [who, "0x" + "23".repeat(32), String(tNew)])).body[0];
    const cb = (await viewCall(chain, "key_history::check_key_at", [who, newk, String(Number(sh[1].from) - 1)])).body[0];
    check("check_key_at: khoa moi luc nay => 1; khoa cu luc truoc doi => 1; khoa cu SAU doi => 0; khoa la => 0; khoa moi TRUOC luc doi => 0 (khoa dang dung tren chuoi chi tinh tu luc doi)", cn === 1 && co === 1 && cx === 0 && cw === 0 && cb === 0, JSON.stringify([cn, co, cx, cw, cb]));
  }
  // ---- ca do: lam hong dang truong thi so sanh phai do ----
  const base = jf("v3-chain", "view-get_identity-issuer-active.json").response;
  const mut = (f) => { const c = structuredClone(base); f(c[0]); const d = []; cmp(base, c, "$", { mode: "shape" }, d); return d.length; };
  check("DO: bo mot khoa -> so sanh do", mut((o) => delete o.did_active) > 0);
  check("DO: u8 thanh chuoi -> so sanh do", mut((o) => { o.issuer_status = String(o.issuer_status); }) > 0);
  check("DO: u64 thanh so -> so sanh do", mut((o) => { o.expires_at = Number(o.expires_at); }) > 0);
  check("DO: them khoa la -> so sanh do", mut((o) => { o.extra = 1; }) > 0);
  check("DO: gia tri khac (mode value) -> so sanh do", (() => { const c = structuredClone(base); c[0].vc_type_mask = "7"; const d = []; cmp(base, c, "$", { mode: "value" }, d); return d.length; })() > 0);
  const txf = jf("v3-chain", "tx-revoke_one.json"); const h2 = chain.tx(A("issuer1"), "status_list::revoke_one", [A("issuer1"), "8", 0]);
  check("DO: giao dich sai vm_status/su kien -> cmpTx do", (() => { const t = structuredClone(chain.txs.get(h2)); t.events[0].data.changed = ["999"]; return cmpTx(txf, t).length; })() > 0);
  // ---- GET /accounts/{a}/transactions (lich su theo sequence_number, dung cho phan do lo la cua dich vu) ----
  {
    const who = "0x" + "5e".repeat(32), other = "0x" + "5f".repeat(32);
    const get = async (p) => { const r = await fetch(chain.base + p); return { status: r.status, body: await r.json() }; };
    const hs = [0, 1, 2].map((i) => chain.tx(who, "did_registry::register_did", ["0x" + Buffer.from(`did:vnu:${who}`).toString("hex"), "0x" + "62".repeat(59), "0x" + String(i).repeat(64)]));
    chain.tx(other, "did_registry::register_did", ["0x" + Buffer.from(`did:vnu:${other}`).toString("hex"), "0x" + "62".repeat(59), "0x" + "3".repeat(64)]);
    chain.resetCalls();
    const all = await get(`/accounts/${who}/transactions?start=0&limit=25`);
    check("lich su: chi giao dich cua nguoi gui nay, tang dan theo sequence_number (ca giao dich abort)", all.status === 200 && all.body.map((t) => t.hash).join() === hs.join() && all.body.map((t) => t.sequence_number).join() === "0,1,2" && all.body[1].success === false, JSON.stringify(all.body.map((t) => [t.sequence_number, t.success])));
    const one = await get(`/transactions/by_hash/${hs[0]}`);
    check("lich su: moi phan tu CUNG dang JSON nhu by_hash", JSON.stringify(all.body[0]) === JSON.stringify(one.body));
    const page = await get(`/accounts/${who}/transactions?start=1&limit=1`);
    check("lich su: start + limit cat dung trang", page.body.length === 1 && page.body[0].sequence_number === "1");
    const end = await get(`/accounts/${who}/transactions?start=3&limit=25`), past = await get(`/accounts/${who}/transactions?start=99&limit=25`);
    check("lich su: start >= sequence_number cua tai khoan => [] (do tren testnet that)", end.status === 200 && JSON.stringify(end.body) === "[]" && JSON.stringify(past.body) === "[]" && (await get(`/accounts/${who}`)).body.sequence_number === "3");
    check("lich su: dem loi goi (account_transactions 4, account 1)", chain.state.calls.get("account_transactions") === 4 && chain.state.calls.get("account") === 1, JSON.stringify([...chain.state.calls]));
    chain.setRateLimit("account_transactions", { left: 1, status: 429, retryAfter: 1 });
    check("lich su: gioi han toc do 429 ap duoc", (await get(`/accounts/${who}/transactions?start=0`)).status === 429);
    chain.state.failHttp.add("account_transactions");
    check("lich su: failHttp => 500", (await get(`/accounts/${who}/transactions?start=0`)).status === 500);
    chain.state.failHttp.delete("account_transactions"); chain.state.rl.delete("account_transactions");
  }

  for (const mt of ["drop-key", "u8-as-string", "u64-as-number", "addr-long", "bits-as-array"]) {
    const c2 = await startFakeChain({ contract: W.package, root: W.root, mutant: mt });
    const r = await scenario1(c2, mt, false); await c2.close();
    check(`DO (mutant fake "${mt}"): ${r.viewDiffs.length} khac biet bi bat`, r.viewDiffs.length > 0, r.viewDiffs[0]?.slice(0, 120));
  }
  await chain.close();
  const bad = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - bad}/${results.length} dat`);
  process.exit(bad ? 1 : 0);
};
main().catch((e) => { console.error(e); process.exit(2); });
