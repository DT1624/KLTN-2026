#!/usr/bin/env node
// Kế hoạch chuyển quyền gốc sang multisig + khoá gói. CHỈ ĐỌC chuỗi và IN kế hoạch.
// Không có chế độ gửi, không nhập khoá, không ký: mỗi bước thật là một lệnh CLI
// để người dùng tự chạy sau khi duyệt. Xem docs/VAN-HANH-DA-CHU-KY.md.
//
// Dùng: node scripts/multisig-root-plan.mjs [--pkg 0x...] [--env chain.env]
//         [--threshold 3] [--owners 0xA,0xB,0xC,0xD,0xE] [--multisig 0x...]
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (name, def) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : def;
};
if (argv.includes("--help") || argv.includes("-h")) {
  console.log("node scripts/multisig-root-plan.mjs [--pkg 0x..] [--env chain.env] [--threshold N] [--owners a,b,c] [--multisig 0x..]");
  process.exit(0);
}

const envPath = resolve(here, "..", opt("env", "chain.env"));
const env = readFileSync(envPath, "utf8");
const pick = (k) => env.match(new RegExp(`^${k}=(\\S+)`, "m"))?.[1];
const PKG = opt("pkg", pick("CONTRACT_ADDRESS"));
const NODE = (pick("CHAIN_FULLNODE") || "").replace(/\/$/, "");
if (!PKG || !NODE) {
  console.error(`Thiếu CONTRACT_ADDRESS hoặc CHAIN_FULLNODE trong ${envPath}`);
  process.exit(1);
}
const TH = Number(opt("threshold", "3"));
const owners = opt("owners", "").split(",").filter(Boolean);
const MS = opt("multisig", "<điền: địa chỉ multisig>");
const slot = (i) => owners[i] || `<điền: chủ sở hữu ${i + 1}>`;

// Đọc chỉ đọc, thử lại vì nút công khai giới hạn tần suất (bài học 23).
async function get(path, init) {
  for (let t = 0; t < 3; t++) {
    try {
      const r = await fetch(`${NODE}${path}`, init);
      if (r.ok) return await r.json();
      if (r.status === 404) return null;
      if (r.status !== 429) throw new Error(`HTTP ${r.status}`);
    } catch (e) {
      if (t === 2) return { __err: String(e.message || e) };
    }
    await new Promise((ok) => setTimeout(ok, 1500 * (t + 1)));
  }
  return { __err: "429 liên tục" };
}
const view = (fn) =>
  get("/view", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ function: `${PKG}::authority::${fn}`, type_arguments: [], arguments: [] }),
  });
const show = (r, f = (x) => x) => (r === null ? "(không có)" : r.__err ? `LỖI: ${r.__err}` : f(r));

const [root, pending, core, reg] = await Promise.all([
  view("get_root_admin"),
  view("get_pending_root"),
  get(`/accounts/${PKG}/resource/0x1::object::ObjectCore`),
  get(`/accounts/${PKG}/resource/0x1::code::PackageRegistry`),
]);
const rootAddr = root?.[0];
const owner = core?.data?.owner;
const pols = reg?.data?.packages?.map((p) => `${p.name}:${p.upgrade_policy?.policy}`);

console.log("== Trạng thái hiện tại (chỉ đọc) ==");
console.log(`fullnode            ${NODE}`);
console.log(`gói (object)        ${PKG}`);
console.log(`get_root_admin      ${show(root, (x) => x[0])}`);
console.log(`get_pending_root    ${show(pending, (x) => x[0])}`);
console.log(`ObjectCore.owner    ${show(core, () => owner)}   (quyền nâng cấp/khoá gói)`);
console.log(`upgrade_policy      ${show(reg, () => pols?.join(", "))}   (1=compatible, 2=immutable)`);
if (rootAddr && owner) {
  console.log(rootAddr === owner ? "Nhận xét: root và chủ gói là CÙNG một địa chỉ; hai quyền cần chuyển/khoá riêng." : "Nhận xét: root và chủ gói KHÁC nhau.");
}
if (pols?.some((p) => p.endsWith(":2"))) console.log("CẢNH BÁO: gói đã bất biến (policy 2); không nâng cấp được nữa.");

const R = rootAddr || "<root hiện tại>";
const O = owner || "<chủ gói hiện tại>";
console.log(`
== Kế hoạch (KHÔNG chạy gì ở đây; mỗi lệnh dưới đây người dùng tự chạy sau khi duyệt) ==
Lệnh dùng 'movement'; có thể thay bằng 'aptos'. Cờ --profile/--url do bạn điền.
Chưa kiểm định dạng payload Multisig trên Movement: diễn tập trên gói THỬ RIÊNG trước.

Bước 1. Tạo multisig ${TH}/${Math.max(owners.length, 5)} (ký bởi chủ sở hữu 1; địa chỉ multisig lấy từ sự kiện/kết quả)
  movement multisig create --additional-owners ${[1, 2, 3, 4].map(slot).join(" ")} --num-signatures-required ${TH}
  # tương đương on-chain: 0x1::multisig_account::create_with_owners
  # Chủ sở hữu 1 là ${slot(0)}. Địa chỉ multisig KHÔNG được giữ vai trò admin/issuer sống.

Bước 2. Root hiện tại đề cử multisig (ký bởi ${R})
  movement move run --function-id ${PKG}::authority::propose_root --args address:${MS}
  # mô phỏng trước: POST ${NODE}/transactions/simulate, chữ ký toàn 0 + khoá công khai thật (bài học 17)

Bước 3. Multisig chấp nhận: đề xuất, phê duyệt đủ ${TH}, thực thi
  movement multisig create-transaction --multisig-address ${MS} --function-id ${PKG}::authority::accept_root
  movement multisig approve --multisig-address ${MS} --sequence-number <điền: số thứ tự giao dịch>   # lặp cho đủ ${TH} chủ sở hữu
  movement multisig execute --multisig-address ${MS}

Bước 4. Kiểm lại (chạy lại script này; mong đợi get_root_admin = ${MS}, get_pending_root = 0x0)
  movement move view --function-id ${PKG}::authority::get_root_admin
  movement move view --function-id ${PKG}::authority::get_pending_root

Bước 5. Khoá gói, KHÔNG ĐẢO NGƯỢC (ký bởi chủ gói ${O}); chỉ sau khi qua danh sách kiểm trong tài liệu
  movement move run --function-id 0x1::object_code_deployment::freeze_code_object --args address:${PKG}
  # mô phỏng trước như bước 2. Sau khi khoá: scripts/deploy.sh verify đòi policy 1, cần chấp nhận 2.

Bước 6. Lưu lạnh hoặc huỷ khoá deployer: CHỈ khi người dùng quyết định, sau bước 4 và 5.

Đảo ngược: trước bước 3, root chạy
  movement move run --function-id ${PKG}::authority::cancel_root_transfer
Bước 3 (đổi root) chỉ đảo lại được bằng cách multisig tự propose_root cho địa chỉ khác. Bước 5 không đảo ngược.
`);
