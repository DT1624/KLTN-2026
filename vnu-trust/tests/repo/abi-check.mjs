// TIER: static   (doi chieu ten ham Move <-> dich vu <-> giao dien; khong can CSDL)
// Đối chiếu TÊN HÀM giữa hợp đồng Move (gói v3), backend Go và GIAO DIỆN.
//
// Vì sao cần: backend cũ từng gọi `vc_registry::issuer_vc` trong khi hợp đồng tên `issue_vc`. Lỗi đó chỉ lộ khi chạy
// với chuỗi thật (chế độ không nối chuỗi bỏ qua xác minh giao dịch). Từ khi giao diện tự ký, tự gửi giao dịch,
// `frontend/src/lib/chain.ts` cũng là nơi gọi tên hàm và sai tên bị fullnode từ chối ngay.
//
// Đọc thẳng mã Move (`public entry fun`, `#[view] public fun`), mã Go (`c.Module("x") + "::y"`) và chain.ts
// (`${MODULE.x}::y`), rồi đối chiếu. Hàm của framework (0x1::multisig_account::*) KHÔNG thuộc gói: kiểm bằng bảng ngoại lệ.
//
// Biến môi trường (để chứng minh ca đỏ trên bản sao, không sửa mã thật):
//   ABI_ROOT      thư mục gốc vnu-trust thay thế (mặc định: gốc repo chứa tệp này)
//   ABI_CHAIN_TS  đường dẫn chain.ts thay thế
//
//   node tests/repo/abi-check.mjs
import { readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = process.env.ABI_ROOT || join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "KHỚP" : "LỆCH"}  ${name}${detail ? `  → ${detail}` : ""}`);
};

// ---------- 1. Move ----------
const moveDir = join(root, "contracts-v2", "sources");
const entry = new Set();
const view = new Set();
for (const file of readdirSync(moveDir).filter((f) => f.endsWith(".move"))) {
  const src = readFileSync(join(moveDir, file), "utf8");
  const module = /module\s+vnu::(\w+)/.exec(src)?.[1];
  if (!module) continue;
  for (const m of src.matchAll(/public\s+entry\s+fun\s+(\w+)/g)) entry.add(`${module}::${m[1]}`);
  // `#[view]`, có thể kèm dòng chú thích `///`, rồi `public fun ten(`
  for (const m of src.matchAll(/#\[view\](?:\s*\/\/[^\n]*)*\s*public\s+fun\s+(\w+)/g)) view.add(`${module}::${m[1]}`);
}
const allMove = new Set([...entry, ...view]);
console.log(`\n=== Hợp đồng v3 khai báo ${entry.size} hàm entry, ${view.size} hàm view ===`);
check("Đọc được mã nguồn Move", allMove.size > 0, `${allMove.size} hàm`);

// ---------- 2. Go ----------
const goDir = join(root, "backend-go", "internal", "chain");
const goSrc = readdirSync(goDir).filter((f) => f.endsWith(".go") && !f.endsWith("_test.go"))
  .map((f) => readFileSync(join(goDir, f), "utf8")).join("\n");
const goNames = new Set();
for (const m of goSrc.matchAll(/c\.Module\("(\w+)"\)\s*\+\s*"::(\w+)"/g)) goNames.add(`${m[1]}::${m[2]}`);
check("Đọc được backend-go/internal/chain", goNames.size > 0, `${goNames.size} hàm`);

// ---------- 3. Giao diện ----------
const chainTs = readFileSync(process.env.ABI_CHAIN_TS || join(root, "frontend", "src", "lib", "chain.ts"), "utf8");
const feModules = new Map();   // khoá MODULE.x -> tên module của gói
for (const m of chainTs.matchAll(/(\w+):\s*`\$\{CHAIN\.contract\}::(\w+)`/g)) feModules.set(m[1], m[2]);
const feExternal = new Map();  // khoá MODULE.x -> "0x1::module" (framework)
for (const m of chainTs.matchAll(/(\w+):\s*"(0x1::\w+)"/g)) feExternal.set(m[1], m[2]);
const feNames = new Set();     // hàm thuộc gói
const feExt = new Set();       // hàm framework
const feUnknownModule = new Set();
for (const m of chainTs.matchAll(/`\$\{MODULE\.(\w+)\}::(\w+)`/g)) {
  if (feModules.has(m[1])) feNames.add(`${feModules.get(m[1])}::${m[2]}`);
  else if (feExternal.has(m[1])) feExt.add(`${feExternal.get(m[1])}::${m[2]}`);
  else feUnknownModule.add(m[1]);
}
check("Đọc được frontend/src/lib/chain.ts", feNames.size > 0, `${feNames.size} hàm của gói, ${feExt.size} hàm framework`);
check("Mọi MODULE.x trong chain.ts đều khai báo (gói hoặc framework)", feUnknownModule.size === 0, [...feUnknownModule].join(", "));

// ---------- 4. Tên dùng phải tồn tại ----------
console.log("\n=== Tên backend/giao diện dùng có tồn tại trong hợp đồng không ===");
for (const [label, names] of [["Go", goNames], ["Giao diện", feNames]]) {
  const missing = [...names].filter((n) => !allMove.has(n));
  check(`${label}: mọi hàm được gọi đều có trong hợp đồng`, missing.length === 0,
    missing.length ? `KHÔNG TỒN TẠI: ${missing.join(", ")}` : `${names.size} hàm đều khớp`);
}
// Ngoại lệ có chủ đích: 0x1::multisig_account (hội đồng gốc). Chỉ đúng module này, đúng các hàm này.
const MULTISIG_ALLOWED = new Set(["owners", "num_signatures_required", "get_pending_transactions", "get_transaction",
  "can_be_executed", "next_sequence_number", "last_resolved_sequence_number",
  "create_with_owners", "create_transaction", "create_transaction_with_hash", "approve_transaction",
  "reject_transaction", "execute_rejected_transaction"].map((f) => `0x1::multisig_account::${f}`));
const extBad = [...feExt].filter((n) => !MULTISIG_ALLOWED.has(n));
check("Hàm framework giao diện gọi chỉ thuộc 0x1::multisig_account và nằm trong bảng ngoại lệ", extBad.length === 0,
  extBad.length ? `NGOÀI BẢNG: ${extBad.join(", ")}` : [...feExt].map((n) => n.split("::")[2]).join(", "));
check("Go không gọi hàm framework qua c.Module (không lẫn 0x1 vào gói)", [...goNames].every((n) => !n.startsWith("0x1")));
// Doi 145.82: giao dien khong con doc get_transaction (khong co ham do trong chain.ts); chi con 4 ham duoi day.
for (const fn of ["owners", "num_signatures_required", "get_pending_transactions", "can_be_executed"]) {
  check(`giao diện đọc hội đồng qua 0x1::multisig_account::${fn}`, feExt.has(`0x1::multisig_account::${fn}`));
}

// ---------- 5. Entry: Move == giao diện; Go == Move trừ hàm chỉ-ghi-chuỗi ----------
console.log("\n=== Hàm entry: hợp đồng, giao diện, Go ===");
// Giao diện gửi, chỉ ghi chuỗi, không có bảng chỉ mục ở Go. Thêm entry vào các module này mà không vào danh sách
// thì phép dưới báo LỆCH để người sửa quyết định có/không cần Go.
const CHAIN_ONLY = new Set(["root_hold::suspend_root", "root_hold::reinstate_root", "trust_window::add_window",
  "trust_window::close_window", "trust_window::link_successor", "key_history::rotate_key"]);
const moveNotFe = [...entry].filter((n) => !feNames.has(n));
check("Mọi hàm entry của hợp đồng đều có trong giao diện (chain.ts ENTRY)", moveNotFe.length === 0, moveNotFe.join(", ") || `${entry.size} hàm`);
const moveNotGo = [...entry].filter((n) => !goNames.has(n));
check("Entry hợp đồng mà Go không gọi == danh sách chỉ-ghi-chuỗi đã khai báo",
  moveNotGo.length === CHAIN_ONLY.size && moveNotGo.every((n) => CHAIN_ONLY.has(n)), moveNotGo.join(", "));
for (const fn of CHAIN_ONLY) check(`${fn}: giao diện gọi, Go không gọi (chỉ ghi chuỗi)`, feNames.has(fn) && !goNames.has(fn), `FE=${feNames.has(fn)} Go=${goNames.has(fn)}`);
const goEntryNotFe = [...goNames].filter((n) => entry.has(n) && !feNames.has(n));
check("Mọi entry Go xác minh đều do giao diện gửi", goEntryNotFe.length === 0, goEntryNotFe.join(", ") || "đủ");

// ---------- 6. Khẳng định cứng của v3 ----------
console.log("\n=== Khẳng định cứng gói v3 ===");
const MUST_ENTRY = ["authority::suspend_admin", "status_list::revoke_one", "status_list::suspend_one", "status_list::reinstate_one",
  "status_list::revoke_many", "status_list::suspend_many", "status_list::reinstate_many", "vc_anchor::anchor_batch",
  "vc_anchor::reissue", "vc_anchor::revoke_root", "authority::propose_root", "authority::accept_root",
  "authority::cancel_root_transfer", "authority::renew_issuer", "root_hold::suspend_root", "root_hold::reinstate_root",
  "trust_window::add_window", "trust_window::close_window", "trust_window::link_successor", "key_history::rotate_key",
  "did_registry::register_did", "did_registry::suspend_own_did", "did_registry::reactivate_own_did"];
for (const fn of MUST_ENTRY) check(`entry ${fn}: Move + giao diện${CHAIN_ONLY.has(fn) ? "" : " + Go"}`,
  entry.has(fn) && feNames.has(fn) && (CHAIN_ONLY.has(fn) || goNames.has(fn)),
  `Move=${entry.has(fn)} FE=${feNames.has(fn)} Go=${goNames.has(fn)}`);
const MUST_VIEW = ["verifier_view::get_verify_bundle_multi", "verifier_view::get_batch_status", "verifier_view::get_identity",
  "verifier_view::get_recipients", "root_hold::is_root_suspended", "trust_window::get_windows", "trust_window::get_successor",
  "key_history::get_key_history", "key_history::find_owner_by_key", "status_list::next_index"];
for (const fn of MUST_VIEW) check(`view ${fn}: Move + giao diện`, view.has(fn) && feNames.has(fn), `Move=${view.has(fn)} FE=${feNames.has(fn)}`);
// Doi 145.82 (ma chet gui di): giao dien da go cac loi goi view duoi day khoi chain.ts (khong ai goi); hop dong VAN co
// (Go hoac cong cu doc van dung), nen chi khang dinh Move co va giao dien KHONG con khai bao.
const MOVE_ONLY_VIEW = ["verifier_view::get_roles", "verifier_view::get_issuer_dashboard", "verifier_view::get_overview",
  "trust_window::issuer_valid_at", "status_list::get_list_meta", "vc_anchor::get_root", "authority::get_pending_root"];
for (const fn of MOVE_ONLY_VIEW) check(`view ${fn}: Move có, giao diện đã bỏ khai báo`, view.has(fn) && !feNames.has(fn), `Move=${view.has(fn)} FE=${feNames.has(fn)}`);
for (const fn of ["verifier_view::get_identity", "verifier_view::get_roles", "verifier_view::get_batch_status"]) {
  check(`view ${fn}: Go cũng gọi`, goNames.has(fn));
}
// Đã BỎ ở v3: *_coded (mã lý do là tham số của hàm thường), get_root_indices, đọc gộp v2, index_in_root, get_dids/get_owners, vc_registry
const REMOVED = [
  ["*_coded (mọi hàm)", (n) => /_coded$/.test(n)],
  ["vc_anchor::get_root_indices", (n) => n === "vc_anchor::get_root_indices"],
  ["verifier_view::get_issuer_snapshot", (n) => n === "verifier_view::get_issuer_snapshot"],
  ["verifier_view::get_batch_snapshot", (n) => n === "verifier_view::get_batch_snapshot"],
  ["verifier_view::get_verify_bundle (và _with_keys)", (n) => /^verifier_view::get_verify_bundle$|^verifier_view::get_verify_bundle_with_keys$/.test(n)],
  ["vc_anchor::index_in_root", (n) => n === "vc_anchor::index_in_root"],
  ["did_registry::get_dids / get_owners", (n) => /^did_registry::(get_dids|get_owners)$/.test(n)],
  ["authority::transfer_root (một bước)", (n) => n === "authority::transfer_root"],
  ["vc_registry::*", (n) => n.startsWith("vc_registry::")],
  ["admin_revoke_root (tên v2)", (n) => /::admin_revoke_root$/.test(n)],
];
for (const [label, pred] of REMOVED) {
  const where = [["Move", allMove], ["Go", goNames], ["giao diện", feNames]].filter(([, s]) => [...s].some(pred)).map(([k]) => k);
  check(`đã bỏ ${label}`, where.length === 0, where.length ? `CÒN Ở: ${where.join(", ")}` : "sạch");
}
check("giao diện không gọi did_registry::get_dids_paginated (danh sách DID chỉ ở dịch vụ)", !feNames.has("did_registry::get_dids_paginated"));

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} KHỚP` +
  (failed.length ? `  — ${failed.length} LỆCH:\n  ${failed.map((f) => f.name).join("\n  ")}` : "  — hợp đồng, backend Go và giao diện gọi cùng một tập hàm"));
process.exit(failed.length ? 1 : 0);
