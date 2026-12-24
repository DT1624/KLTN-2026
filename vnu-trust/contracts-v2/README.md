# vnu-trust/contracts-v2

Hợp đồng Move của **VNU-Trust**. Gói đang dùng là v3; phần mô tả chi tiết dưới đây viết cho v2, điểm v3 đổi xem
[../docs/THIET-KE-V3.md](../docs/THIET-KE-V3.md). Văn bằng được neo **theo lô**: chuỗi chỉ giữ gốc Merkle
của mỗi lô và một dải bit trạng thái kiểu W3C Bitstring Status List cho mỗi đơn vị cấp. Chuỗi không lưu người
nhận, nội dung hay băm của từng văn bằng.

Gói v1 cũ ở `../archive/contracts-v1/` (chỉ tham chiếu).

| Mục | Giá trị |
|---|---|
| Mạng | Aptos testnet, chain id 2, fullnode `https://api.testnet.aptoslabs.com/v1`. Framework ghim `aptos-framework` commit `be243488` |
| Gói đang dùng | `0x6d9b64dc728b78814222f1fa295f98317f720fdc4caaf1f15f4a2143b476ac14` (object, xuất bản 24/12/2026, tx `0x90227f82…6883`) |
| Gói thử cũ (số đo khoá luận, Movement testnet) | `0x1fce8a069d49911a3421d882eff46da74be5c83d08072dc14b96b61cddd4779c` (25/11/2026), không còn dùng |
| Gốc | Hội đồng 3/5 (`0x1::multisig_account`) `0x75caec3f4d20f042628bbba67f52e2b4c0b52f49f243f3fef2153b9a8a775a3b`; cũng là chủ object = quyền nâng cấp |
| Nguồn sự thật cho địa chỉ ứng dụng dùng | `../chain.env` |

## Cấu trúc

```
sources/
  authority.move      root → admin → issuer, uỷ quyền sub-issuer, chuyển root 2 bước
  did_registry.move   đăng ký / cập nhật / tạm ngưng / thu hồi DID
  vc_anchor.move      neo gốc Merkle theo lô (anchor_batch), admin thu hồi cả lô
  status_list.move    bitstring thu hồi / tạm ngưng theo chỉ số, mỗi issuer một danh sách
  utils/constants.move  bit loại văn bằng, lý do thu hồi
  utils/errors.move     toàn bộ mã abort
tests/
  helpers/test_utils.move   fixture: setup(), user(), admin(), issuer(), delegator(), sub_issuer(), issue()
  did_registry_test.move    đặc tả vòng đời DID
  authority_test.move       đặc tả cây quyền, chuyển root, nâng cấp
  vc_anchor_test.move       đặc tả neo lô, cấp lại, thu hồi cả lô
  status_list_test.move     đặc tả dải bit: quyền đổi bit, lô, bỏ qua mục không áp dụng
  audit_findings_test.move  kịch bản tấn công F-xx / M-xx / R-xx, PASS = lỗ hổng đã đóng
```

Mỗi test là **một luật**, đặt tên `<hàm>_<điều kiện>`. Test abort kiểm đúng **mã lỗi
và module** nơi abort xảy ra (`location = …`), để không PASS nhầm vì một phép kiểm
khác chặn trước.

Phụ thuộc giữa các module: `vc_anchor` → `status_list` → `authority` → `did_registry`
(`vc_anchor` cũng gọi thẳng `authority`).

```mermaid
flowchart LR
  R((Root)) -->|grant_admin| A[Admin]
  R & A -->|approve_issuer| I[Issuer]
  I -->|approve_issuer + bit DELEGATION| SI[Sub-issuer]
  I & SI -->|anchor_batch| VC[(Gốc Merkle + chỉ số)]
  H[Holder] -->|register_did| DID[(DID)]
  A -->|admin_*_did / admin_revoke_root / status_list| DID & VC
```

Muốn làm bất cứ việc gì cũng phải có **DID đang hoạt động**. Riêng root được miễn.

### Bất biến

1. Mỗi địa chỉ giữ **tối đa một** vai trò: root, admin còn sống, hoặc issuer còn sống
   ("còn sống" = chưa bị thu hồi, kể cả đang tạm ngưng).
2. Mọi vai trò trừ root chỉ dùng được khi DID của địa chỉ đang ACTIVE.
3. Sub-issuer chỉ hợp lệ khi **bản ghi** issuer đã cấp nó còn hợp lệ. Cha bị tạm
   ngưng, thu hồi, hết hạn, hoặc được cấp lại thành bản ghi mới thì con mất quyền.
4. `admin_revoke_did` thu hồi luôn vai trò của địa chỉ đó (M-01), và **DID đã thu
   hồi là vĩnh viễn**: địa chỉ đó không đăng ký DID lại được (C1, `E_DID_PERMANENTLY_REVOKED`
   2013 — thay F-05). Người bị thu hồi lập ví mới và đi đường cấp lại (C3).
5. Cấp lại sau thu hồi tạo bản ghi mới (`version + 1`), bản ghi cũ giữ làm vết.
6. Issuer tự tạm ngưng / thu hồi VC **của mình** (`status_list::suspend` / `revoke`)
   khi DID còn ACTIVE và vai trò chưa bị tạm ngưng / thu hồi. Hết hạn uỷ quyền vẫn
   thu hồi được.
7. **Chuỗi không biết ai nhận VC.** `anchor_batch` chỉ ghi gốc Merkle 32 byte, issuer,
   loại (đúng **một** bit nằm trong mask của issuer), số lượng, và các chỉ số trong
   danh sách trạng thái của issuer. Không có holder, CID, hash từng VC trong tham số,
   storage hay sự kiện. Mỗi gốc neo tối đa một lần (`E_ROOT_EXISTS`); mỗi chỉ số cấp
   tối đa một lần (`E_INDEX_USED`), chỉ số < 131072.
8. Trạng thái VC là **bitstring theo chỉ số** (thứ tự BSL: chỉ số 0 là bit trái nhất
   của byte 0), ba chuỗi mỗi issuer: used / revoked / suspended, mỗi chuỗi 16384 byte.
   Thu hồi issuer **không** làm VC đã cấp mất hiệu lực. Ai được đổi trạng thái: issuer
   với danh sách của mình; issuer cha **hiện hành** với danh sách của sub-issuer (cha
   được cấp lại thành bản ghi mới thì mất quyền); admin/root với mọi danh sách. Kích
   hoạt lại (`reinstate`) chỉ admin/root. Lô 1–256 chỉ số tăng nghiêm ngặt; lỗi phân
   quyền abort cả lô, còn mục không chuyển được thì **bỏ qua** và ghi vào
   `StatusChangedEvent.skipped`. Thu hồi luôn đứng trên tạm ngưng.
9. Admin/root thu hồi **cả lô** bằng `admin_revoke_root` (vĩnh viễn, ghi lý do). Lý do
   mọi thao tác dài tối đa 64 byte. Hết hạn VC không còn được đo trên chuỗi: nằm trong
   nội dung VC, do bên xác minh kiểm. Cấp lại khi mất khoá: `vc_anchor::reissue` làm
   **nguyên tử** trong một giao dịch: neo gốc mới với đúng một chỉ số mới và thu hồi
   (lý do `replaced`) chỉ số cũ. Người ký là issuer của VC cũ hoặc issuer cha hiện hành
   của nó (admin không dùng được); VC cũ phải đã cấp, chưa thu hồi và không đang tạm
   ngưng (3026 / 3004 / 3027). Chuỗi phát `VCReissuedEvent` (không có holder) nhưng
   không lưu liên kết cũ - mới trong trạng thái.
10. **Chuỗi không kiểm holder; phép kiểm chuyển ra ngoài chuỗi** (hệ quả của bất biến 7).
   v1 gọi `did_registry::get_active_did_string(holder)` trong `issue_internal`, nên cấp
   cho holder chưa có DID hoặc DID không ACTIVE thì abort, và chuỗi DID holder nằm công
   khai trong `VCIssuedEvent`. v2 bỏ hàm đó (26/11, chỉ còn `assert_owner_active`
   dùng cho issuer/admin). Holder nay được kiểm ở:
   - **trình duyệt đơn vị cấp, trước khi ký**: DID khai cho người nhận kết thúc bằng địa chỉ ví và trùng DID
     đang ACTIVE của ví đó trên chuỗi (`has_active_did`, `get_did_by_owner`); không tự cấp cho mình;
   - **lúc xác minh**: lá Merkle băm nội dung VC (có DID người nhận); người nhận phải trùng người trình bày
     và DID của họ phải đang ACTIVE.

   Issuer gọi thẳng `anchor_batch`, bỏ qua giao diện, thì chuỗi vẫn nhận lá của một holder không tồn tại. Lá
   đó **vô hại**: không ai có khoá để giải mã phong bì hay ký bản trình bày dưới DID ấy; lô vẫn mang địa chỉ
   issuer, admin thu hồi được bằng `admin_revoke_root`.

## Loại văn bằng (`vc_type_mask`)

| Bit | Giá trị | Loại |
|---|---|---|
| 0 | 1 | Cử nhân |
| 1 | 2 | Thạc sĩ |
| 2 | 4 | Tiến sĩ |
| 3 | 8 | Bảng điểm |
| 4 | 16 | Chứng chỉ vi mô |
| 5 | 32 | Uỷ quyền — **chỉ root cấp được** |

`approve_issuer` đòi mask khác 0 và chỉ gồm 6 bit trên. `issue_vc` đòi `vc_type`
là **đúng một** bit và bit đó nằm trong mask của issuer.

Chuỗi DID: `did:vnu:` + phần giữa tuỳ ý + địa chỉ chủ (`0x` + 64 hex thường), tối đa 128 byte. Hệ thống (giao diện, backend) chỉ sinh và chỉ chấp nhận khi đăng ký dạng `did:vnu:<địa chỉ>`; đoạn giữa chỉ để tương thích, không mang vai trò.

## Kiểm thử

303 phép kiểm (197 phép dựng hành vi vi phạm), đạt với cả hai trình biên dịch. Kiểm thử đột biến (chạy **tuần tự**,
máy 3 GB RAM): `python3 ../tests/mutation/core.py --all --kind move` (hoặc `make mut-all K=move` từ thư mục gốc) — 24 mục lõi; bộ 42 mục cũ lưu ở `tests/mutation/engine/contracts.py` (42/42 bị bắt, 28/11/2026).

```bash
aptos move test --skip-fetch-latest-git-deps      # aptos CLI
```

⚠️ Quy ước dự án: chú thích và chuỗi trong Move chỉ dùng **ASCII** (bản CLI Movement từng từ chối ký tự
ngoài ASCII, `E01001 invalid character`; giữ quy ước để mã dùng được với mọi CLI). Viết chú thích tiếng Việt **không dấu**. Kiểm nhanh:

```bash
grep -rnP '[^\x00-\x7F]' sources tests || echo "ASCII sạch"
```

Kiểm tên hàm giữa hợp đồng, backend Go và giao diện:

```bash
node ../tests/repo/abi-check.mjs
```

## Xuất bản

Xem [../docs/HUONG-DAN-TRIEN-KHAI-V3.md](../docs/HUONG-DAN-TRIEN-KHAI-V3.md). Tóm tắt:

```bash
cd ~/KLTN/vnu-trust
./scripts/deploy.sh check && ./scripts/deploy.sh simulate publish   # không gửi gì (chỉ biên dịch thử)
./scripts/deploy.sh publish        # khoá nhập ẩn; sau này: ./scripts/deploy.sh upgrade
```

- `simulate` chỉ kiểm + biên dịch thử, không mô phỏng thực thi: `--local` của movement 3.5.0 gửi giao dịch thật
  (sự cố 30/11/2026), nên script không dùng nó.

- `scripts/deploy.sh` xuất bản gói này theo object code deployment (`create-object-and-publish-package`,
  `--address-name vnu --named-addresses root_admin=<ROOT>`); `make deploy-check|deploy-simulate|deploy-contract|deploy-upgrade`.
- `root_admin` mặc định là địa chỉ ví xuất bản (`--root-admin` ghi đè, cấm `0x0`). Ví xuất bản là **chủ object**, giữ
  **quyền nâng cấp** duy nhất (chính sách `compatible`: chỉ được thêm hàm/struct/module; không dùng freeze).
  Đổi gốc bằng `propose_root` → `accept_root`; việc này không chuyển quyền nâng cấp.
- `init_module` tạo mọi tài nguyên lúc xuất bản và không chạy lại khi nâng cấp. Với gói object,
  `init_delegation_registry` không gọi được (đòi người ký là `@vnu`, là object không có khoá); không cần vì `init_module` đã tạo.
- `--included-artifacts none` chỉ bỏ mã nguồn khỏi chuỗi; bytecode vẫn công khai.

## Nâng cấp

```bash
./scripts/deploy.sh upgrade     # hoặc make deploy-upgrade; mô phỏng trước bằng: ./scripts/deploy.sh simulate upgrade
```

- Gói là object: **quyền nâng cấp = chủ object** (ví đã xuất bản, cũng là root ban đầu).
- Chính sách `compatible`: chỉ được **thêm** hàm, struct, module. Không đổi trường struct đã có, không đổi chữ ký hàm
  `public`/`entry`, không đổi abilities.
- `init_module` **không chạy lại** cho module cũ. Module **mới** thêm khi nâng cấp thì có `init_module` chạy, với
  signer của object.
- **Không dùng được** mẫu "entry khởi tạo do `@vnu` ký" (vd. `authority::init_delegation_registry`): `@vnu` là
  object, không có khoá để ký.
- Muốn đặt lại root hoặc đổi bố cục storage thì phải xuất bản ở **địa chỉ mới** (nâng cấp không làm được).
- `--included-artifacts none` chỉ giấu mã nguồn; bytecode vẫn công khai.
- **Không dùng `--local`** của movement 3.5.0: lệnh này gửi giao dịch thật (sự cố 30/11/2026). `deploy.sh simulate`
  chỉ biên dịch thử.

## Gas

Số đo giao dịch thật trên gói v2 `0x162ce175…4541e` (Movement testnet), p50 của 6 lượt độc lập (24 mẫu với `register_did`),
đo ngày 30/11/2026. Nguồn: `../eval/results/2026-11-30/summary.json` (`tx.<hàm>.gas.p50`). Giá gas 100 octa
(tiền phí = gas × 100 octa).

| Hàm | Gas p50 |
|---|---|
| `register_did` | 439,5 |
| `approve_issuer` | 460,5 |
| `anchor_batch` (N=1) | 3319 |
| `anchor_batch` (N=4) | 1625 |
| `anchor_batch` (N=16) | 5551 |
| `anchor_batch` (N=64) | 12294 |
| `status_list::suspend` | 529,5 |
| `status_list::reinstate` | 367 |
| `status_list::revoke` | 508 |
| `status_list::revoke` (16, issuer) | 5213,5 |
| `status_list::revoke` (64, admin) | 13603 |
| `revoke_issuer` | 297,5 |
| `admin_revoke_root` | 293,5 |

Lưu ý: gas phụ thuộc trạng thái chuỗi và chỉ số được chọn nên không đơn điệu theo N (vd. `anchor_batch(1)` p50 cao hơn
N=4). Bảng "Đánh đổi kích thước lô" bên dưới là số đo của gói thử cũ (25/11/2026).

Lấy gas thử: Aptos testnet không có faucet API; giao diện nhận gas qua vòi của dịch vụ (`POST /api/gas/drip`) hoặc
trang faucet web. Vòi chỉ cấp cho **ví của chính người xin**, để có gas; hệ thống không có chức năng chuyển token.

## Đánh đổi kích thước lô

Gas đo bằng mô phỏng trên Movement testnet với gói v2 (khoá luận, Hình 4.4): lô 256 khoảng 25.600 gas với chỉ số ngẫu nhiên, 5.400 với chỉ số liền nhau. Số đo giao dịch thật (25/11/2026), đơn vị gas:

| N | `anchor_batch` | thu hồi |
|---|---|---|
| 1 | 487 | 962 |
| 16 | 5843 | 5828 |
| 64 | 11821 | 12536 |
| 256 | 11990 | 14724 |

- **Bằng chứng Merkle**: dài log2 N băm; lô 256 ⇒ 8 băm. Lô lớn không làm bằng chứng dài đáng kể.
- **Cấp là tất cả hoặc không**: một chỉ số hỏng ⇒ abort cả lô. Vì vậy phải chạy khô, gom hết lỗi E1 trước khi ký.
- **Thu hồi bỏ qua mục không áp dụng** (đã thu hồi, chưa cấp…), số bị bỏ qua nằm ở
  `StatusChangedEvent.skipped`; không abort cả lô.
- **`admin_revoke_root` ảnh hưởng cả lô**: thu hồi một gốc là thu hồi mọi văn bằng trong lô đó.
- **Quyền riêng tư**: trên chuỗi chỉ có số lượng (`count`) và các chỉ số công khai. Lô lớn che được từng cá nhân
  nhưng lộ quy mô của cả đợt cấp.
- **Cấp lại luôn là lô 1** (một văn bằng thay thế), không gom vào lô lớn.

## Mã abort

Mã nằm trong `vm_status` dưới dạng hex, ví dụ `0x3e9` = 1001.

| Nhóm | Mã | Hay gặp |
|---|---|---|
| Authority | 1001–1021 | 1001 không phải root · 1010 không phải admin đang hoạt động · 1012 hết hạn uỷ quyền · 1013 loại văn bằng vượt quyền · 1016 xung đột vai trò · 1018 đích được bảo vệ · 1019 issuer cha không còn hợp lệ · 1020 mask / loại văn bằng sai · 1021 đề cử root sai |
| Identity | 2001–2013 | 2003 DID không hoạt động · 2007 địa chỉ đã có DID · 2008 CID sai · 2011 chuỗi DID không gắn với địa chỉ · 2012 chủ tự khoá · 2013 DID đã thu hồi vĩnh viễn (C1) |
| Credential | 3004, 3011, 3017–3027 | 3004 VC đã thu hồi · 3011 lô sai (rỗng, quá 256, không tăng nghiêm ngặt) · 3017 gốc đã neo · 3018 gốc chưa neo · 3019 gốc đã thu hồi · 3020 chỉ số ≥ 131072 · 3021 chỉ số đã cấp · 3022 issuer chưa có danh sách · 3023 purpose khác 0/1/2 (view `get_status_list`: 0 thu hồi, 1 tạm ngưng, 2 đã dùng) · 3024 lý do quá 64 byte · 3025 người gọi không phải issuer / cha hiện hành / admin · 3026 chỉ số chưa cấp cho VC nào · 3027 VC cũ đang tạm ngưng. Các mã khác của v1 đã xoá khỏi `errors.move`, số hiệu còn lại giữ nguyên nên dải có lỗ |
| Utils | 4001, 4004–4006 | 4001 hash không đủ 32 byte · 4004 trang sai · 4005 kết quả quá lớn, dùng `*_paginated` · 4006 đã khởi tạo |

Danh sách đầy đủ ở `sources/utils/errors.move`.

## Tài liệu liên quan

- `docs/diagrams/`: sơ đồ module và luồng gọi của gói v2.
- `../docs/DESIGN_HOLDER_CUSTODY.md`: phần ngoài chuỗi (két, hộp thư mù, xác minh trong trình duyệt).

⚠️ Không commit `.aptos/` hay `.movement/`: chứa khoá riêng, và khoá của địa chỉ xuất bản là khoá gốc.
