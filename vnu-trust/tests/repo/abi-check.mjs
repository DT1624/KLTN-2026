// Đối chiếu TÊN HÀM giữa contract, backend Go và GIAO DIỆN.
//
// Vì sao cần: backend cũ từng gọi `vc_registry::issuer_vc` trong khi contract
// tên là `issue_vc`. Lỗi đó không có bài kiểm thử nào bắt được cho tới khi
// chạy thật với chuỗi thật — vì ở chế độ không nối chuỗi, việc xác minh giao
// dịch bị bỏ qua nên tên hàm sai chẳng gây hậu quả gì.
//
// Kịch bản này đọc thẳng mã nguồn Move, rút ra tập hàm `public entry fun` và
// `#[view] public fun`, rồi đối chiếu với tên mà backend Go đang dùng.
// (Backend TS đã gỡ 05/12/2026; trước đó tệp này đối chiếu cả hai backend.)
//
// Từ khi giao diện TỰ KÝ VÀ TỰ GỬI giao dịch, `frontend/src/lib/chain.ts` cũng
// là một nơi gọi tên hàm hợp đồng — và là nơi sai tên gây hậu quả sớm nhất, vì
// giao dịch bị fullnode từ chối ngay. Nên nó cũng được đối chiếu ở đây.
//
//   node tests/repo/abi-check.mjs
import { readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const rows = [];
const check = (name, ok, detail = "") => {
  rows.push({ name, ok });
  console.log(`  ${ok ? "KHỚP" : "LỆCH"}  ${name}${detail ? `  → ${detail}` : ""}`);
};

// ---------- 1. Rút tên hàm từ mã nguồn Move ----------
const moveDir = join(root, "contracts-v2", "sources");
const contract = { entry: new Map(), view: new Map() };

for (const file of readdirSync(moveDir).filter((f) => f.endsWith(".move"))) {
  const src = readFileSync(join(moveDir, file), "utf8");
  const module = /module\s+vnu::(\w+)/.exec(src)?.[1];
  if (!module) continue;

  // `public entry fun ten(` — có thể xuống dòng giữa tên và dấu ngoặc
  for (const m of src.matchAll(/public\s+entry\s+fun\s+(\w+)/g)) {
    contract.entry.set(`${module}::${m[1]}`, true);
  }
  // `#[view]`, có thể kèm các dòng chú thích `///`, rồi tới `public fun ten(`.
  // Trước đây cho tối đa 80 ký tự ở giữa nên chú thích dài làm mất hàm view.
  for (const m of src.matchAll(/#\[view\](?:\s*\/\/[^\n]*)*\s*public\s+fun\s+(\w+)/g)) {
    contract.view.set(`${module}::${m[1]}`, true);
  }
}

const allContract = new Set([...contract.entry.keys(), ...contract.view.keys()]);
console.log(`\n=== Contract khai báo ${contract.entry.size} hàm entry, ${contract.view.size} hàm view ===`);
check("Đọc được mã nguồn Move", allContract.size > 0, `${allContract.size} hàm`);

// ---------- 3. Tên hàm mà backend Go dùng ----------
// registry.go viết dạng `c.Module("did_registry") + "::register_did"`
const goSrc = readdirSync(join(root, "backend-go", "internal", "chain"))
  .filter((f) => f.endsWith(".go"))
  .map((f) => readFileSync(join(root, "backend-go", "internal", "chain", f), "utf8"))
  .join("\n");

const goNames = new Set();
for (const m of goSrc.matchAll(/c\.Module\("(\w+)"\)\s*\+\s*"::(\w+)"/g)) {
  goNames.add(`${m[1]}::${m[2]}`);
}
check("Đọc được backend-go/internal/chain", goNames.size > 0, `${goNames.size} hàm`);

// ---------- 3b. Tên hàm mà GIAO DIỆN dùng ----------
// chain.ts viết dạng `${MODULE.didRegistry}::register_did`, với MODULE.x là
// `${CHAIN.contract}::did_registry`.
const chainTs = readFileSync(join(root, "frontend", "src", "lib", "chain.ts"), "utf8");
const feModules = new Map();
for (const m of chainTs.matchAll(/(\w+):\s*`\$\{CHAIN\.contract\}::(\w+)`/g)) {
  feModules.set(m[1], m[2]);
}
const feNames = new Set();
for (const m of chainTs.matchAll(/`\$\{MODULE\.(\w+)\}::(\w+)`/g)) {
  const mod = feModules.get(m[1]);
  if (mod) feNames.add(`${mod}::${m[2]}`);
}
check("Đọc được frontend/src/lib/chain.ts", feNames.size > 0, `${feNames.size} hàm`);

// ---------- 4. Mọi tên backend dùng đều phải tồn tại trong contract ----------
console.log("\n=== Tên backend dùng có tồn tại trong contract không ===");
for (const [label, names] of [["Go", goNames], ["Giao diện", feNames]]) {
  const missing = [...names].filter((n) => !allContract.has(n));
  check(`${label}: mọi hàm được gọi đều có trong contract`, missing.length === 0,
    missing.length ? `KHÔNG TỒN TẠI: ${missing.join(", ")}` : `${names.size} hàm đều khớp`);
}

// ---------- 5. Giao diện gửi giao dịch, backend xác minh giao dịch đó bằng tên hàm nó biết ----------
// Giao diện gọi một hàm mà backend không có trong bảng của mình thì giao dịch lên chuỗi thành công nhưng
// backend từ chối ghi chỉ mục — hỏng nửa chừng, kiểu hỏng khó chẩn đoán nhất.
console.log("\n=== Giao diện ↔ backend Go ===");
// root_hold / trust_window: giao dien gui, chi ghi chuoi (xem muc "Goi nang cap" o duoi: danh sach CHAIN_ONLY_FE).
const CHAIN_ONLY_PRE = /^(root_hold|trust_window|key_history)::/;
const feNotGo = [...feNames].filter((n) => contract.entry.has(n) && !goNames.has(n) && !CHAIN_ONLY_PRE.test(n));
if (feNotGo.length) console.log(`       giao diện có mà Go thiếu: ${feNotGo.join(", ")}`);
check("Mọi hàm entry giao diện gửi đều có trong bảng của backend Go", feNotGo.length === 0,
  feNotGo.length ? feNotGo.join(", ") : "đủ");

// ---------- 6. Hàm entry đã sửa trong đợt rà soát phải còn/đã mất đúng ----------
console.log("\n=== Hệ quả của đợt sửa contract ===");
check("transfer_root một bước đã bị bỏ khỏi contract",
  !allContract.has("authority::transfer_root"),
  "chuyển root nay là hai bước propose_root + accept_root");
check("Backend Go và giao diện không còn gọi transfer_root",
  !goNames.has("authority::transfer_root") && !feNames.has("authority::transfer_root"));
for (const fn of ["authority::propose_root", "authority::accept_root",
                  "authority::cancel_root_transfer", "authority::can_delegate",
                  "authority::get_pending_root", "did_registry::reactivate_own_did",
                  "did_registry::suspend_own_did",
                  // Goi v2 (contracts-v2): neo goc Merkle + danh sach trang thai bitstring
                  "vc_anchor::anchor_batch", "vc_anchor::reissue", "vc_anchor::admin_revoke_root",
                  "vc_anchor::get_root", "vc_anchor::root_count",
                  "status_list::revoke", "status_list::suspend", "status_list::reinstate",
                  "status_list::get_status_list", "status_list::get_status", "status_list::get_list_meta"]) {
  check(`contract có ${fn}`, allContract.has(fn));
}

// 92.2 (dac ta 03/12/2026, goi publish). Moi muc la mot RAO: do khi hop dong/dich vu/giao dien lech nhau.
console.log("\n=== Bo API 03/12/2026: get_root_indices, renew_issuer; bo index_in_root, get_dids, get_owners ===");
check("contract co vc_anchor::get_root_indices (C1)", allContract.has("vc_anchor::get_root_indices"));
check("contract co authority::renew_issuer (C5)", allContract.has("authority::renew_issuer"));
check("contract da BO vc_anchor::index_in_root (C1: hoi tung chi so lam lo van bang cu the cho nut day du)",
  !allContract.has("vc_anchor::index_in_root"));
check("contract da BO did_registry::get_dids va get_owners (C6: khong phan trang, abort khi > 500)",
  !allContract.has("did_registry::get_dids") && !allContract.has("did_registry::get_owners"),
  `get_dids=${allContract.has("did_registry::get_dids")} get_owners=${allContract.has("did_registry::get_owners")}`);
// (Dac ta C6 nhac ca get_owner nhung hop dong khong co ham do; chi doi chieu cac ham thuc su ton tai.)
check("contract giu ban phan trang get_dids_paginated + get_did / get_did_by_owner (C6)",
  ["did_registry::get_dids_paginated", "did_registry::get_did", "did_registry::get_did_by_owner"].every((f) => allContract.has(f)));
// Giao dien doc get_root_indices de kiem phep "chi so thuoc dung lo da neo" (verify.ts); khong ai con goi index_in_root.
for (const [label, names] of [["Go", goNames], ["Giao dien", feNames]]) {
  check(`${label}: khong con goi vc_anchor::index_in_root / did_registry::get_dids / get_owners`,
    !names.has("vc_anchor::index_in_root") && !names.has("did_registry::get_dids") && !names.has("did_registry::get_owners"));
}
check("vc_anchor::get_root_indices: giao dien goi (verify.ts, nhom hieu luc)", feNames.has("vc_anchor::get_root_indices"), `FE=${feNames.has("vc_anchor::get_root_indices")}`);
// renew_issuer la entry: giao dien gui (trang don vi cap) => backend phai co trong bang de xac minh giao dich.
check("authority::renew_issuer: Go + giao dien deu goi (giao dien gui, backend xac minh giao dich)",
  goNames.has("authority::renew_issuer") && feNames.has("authority::renew_issuer"),
  `Go=${goNames.has("authority::renew_issuer")} FE=${feNames.has("authority::renew_issuer")}`);

for (const old of ["vc_registry::issue_vc", "vc_registry::revoke_vc", "vc_registry::reissue_vc",
                   "vc_registry::admin_revoke_vcs", "vc_registry::get_live_counts"]) {
  check(`goi v2 khong con ${old}; khong backend/giao dien nao goi no`,
    !allContract.has(old) && !goNames.has(old) && !feNames.has(old));
}
// Moi ham v2 backend/giao dien thuc dung phai co mat o ca hai noi (entry: Go + giao dien khi giao dien gui).
for (const fn of ["vc_anchor::anchor_batch", "vc_anchor::reissue", "vc_anchor::admin_revoke_root", "status_list::revoke",
                  "status_list::suspend", "status_list::reinstate"]) {
  check(`${fn}: Go + giao dien deu goi`, goNames.has(fn) && feNames.has(fn),
    `Go=${goNames.has(fn)} FE=${feNames.has(fn)}`);
}
for (const fn of ["vc_anchor::get_root", "status_list::get_status_list", "status_list::get_status",
                  "status_list::get_list_meta"]) {
  check(`${fn}: Go goi`, goNames.has(fn), `Go=${goNames.has(fn)}`);
}


// ---------- Goi nang cap: ham *_coded (ma ly do u8), root_hold, trust_window, verifier_view ----------
// Quy tac: moi entry *_coded cua Move phai co o CA Go (backend xac minh giao dich, ghi chi muc) VA giao dien (gui). Cac entry cua
// root_hold / trust_window do giao dien gui va CHI ghi len chuoi (khong co bang chi muc o Go: Go khong goi). Danh sach nay la ngoai le
// co chu dich: them entry moi vao hai module do ma khong vao danh sach thi phep (b) bao LECH, de nguoi sua phai quyet dinh co/khong can Go.
console.log("\n=== Goi nang cap: *_coded, root_hold, trust_window, verifier_view ===");
const CHAIN_ONLY_FE = new Set(["root_hold::suspend_root", "root_hold::reinstate_root", "trust_window::add_window",
  "trust_window::close_window", "trust_window::link_successor"]);
const codedMove = [...contract.entry.keys()].filter((k) => /_coded$/.test(k));
check("contract co 11 ham entry *_coded", codedMove.length === 11, `${codedMove.length}: ${codedMove.join(", ")}`);
for (const fn of codedMove) {
  check(`${fn}: Move + Go + giao dien deu co`, goNames.has(fn) && feNames.has(fn), `Go=${goNames.has(fn)} FE=${feNames.has(fn)}`);
}
const goCodedNotMove = [...goNames].filter((n) => /_coded$/.test(n) && !contract.entry.has(n));
check("Go khong goi ham *_coded nao ma contract khong co", goCodedNotMove.length === 0, goCodedNotMove.join(", ") || "sach");
const newEntry = [...contract.entry.keys()].filter((k) => /^(root_hold|trust_window)::/.test(k));
check("(a) entry root_hold/trust_window cua Move == danh sach chi-chuoi da khai bao",
  newEntry.length === CHAIN_ONLY_FE.size && newEntry.every((k) => CHAIN_ONLY_FE.has(k)), newEntry.join(", "));
for (const fn of CHAIN_ONLY_FE) {
  check(`(b) ${fn}: giao dien goi, Go khong goi (chi ghi chuoi)`, feNames.has(fn) && !goNames.has(fn), `FE=${feNames.has(fn)} Go=${goNames.has(fn)}`);
}
for (const fn of ["root_hold::is_root_suspended", "trust_window::issuer_valid_at", "trust_window::get_windows", "trust_window::get_successor",
                  "verifier_view::get_issuer_snapshot", "verifier_view::get_batch_snapshot", "verifier_view::get_verify_bundle"]) {
  check(`view ${fn}: contract co va giao dien goi`, contract.view.has(fn) && feNames.has(fn), `Move=${contract.view.has(fn)} FE=${feNames.has(fn)}`);
}

// ---------- key_history: doi khoa giu nguyen dia chi ----------
// Khoa tap ham cong khai. Giao dien gui rotate_key; dich vu chi DOC khoa hien hanh (chuoi la nguon su that, khong co bang chi muc).
console.log("\n=== key_history ===");
const KH_ENTRY = ["key_history::rotate_key"];
const KH_VIEW = ["key_history::get_key_history", "key_history::get_current_key", "key_history::get_key_at", "key_history::check_key_at",
  "key_history::find_owner_by_key", "verifier_view::get_verify_bundle_with_keys", "did_registry::has_did"];
const khEntry = [...contract.entry.keys()].filter((k) => k.startsWith("key_history::"));
check("entry cua key_history == {rotate_key}", khEntry.length === 1 && khEntry[0] === KH_ENTRY[0], khEntry.join(", "));
for (const fn of KH_VIEW) check(`view ${fn}: contract co`, contract.view.has(fn));

check("rotate_key: giao dien goi, Go khong goi", feNames.has(KH_ENTRY[0]) && !goNames.has(KH_ENTRY[0]));
check("view find_owner_by_key: giao dien goi (khoi phuc vi)", feNames.has("key_history::find_owner_by_key"));

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} KHỚP` +
  (failed.length ? `  — ${failed.length} LỆCH:\n  ${failed.map((f) => f.name).join("\n  ")}` : "  — contract, backend Go và giao diện gọi cùng một tập hàm"));
process.exit(failed.length ? 1 : 0);
