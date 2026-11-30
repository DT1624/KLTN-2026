# Rà soát hợp đồng VNU-Trust: cập nhật 20/11/2026 (`upgrade_number` 2)

> Tài liệu này mô tả gói v1 (đã lưu trữ ở `../archive/contracts-v1/sources/`); gói đang dùng là `contracts-v2`.

> Chỉ phân tích và đề xuất, **không sửa mã**. Bằng chứng chạy lại ngày 20/11:
> `aptos move test` **288/288 PASS** · `node scripts/abi-check.mjs` **28/28 KHỚP** ·
> biên dịch lại bằng `movement` rồi so sha256 bytecode với chuỗi: **5/5 module khớp**.
> Tức là mã được rà ở đây **đúng là** thứ đang chạy trên chuỗi.
> Bản rà soát gốc (13/11, trước hai lần nâng cấp) đã được gộp vào mục 9.
> Tài liệu định nghĩa M-xx (`SECURITY_REVIEW.md`) không còn trong `docs/`, nên mục 5.1
> ghi lại một dòng tóm tắt cho mỗi mã.

## 1. Tóm tắt

- Hệ thống SSI và văn bằng của ĐHQGHN trên Movement testnet, gồm 3 module: `did_registry` (DID), `authority` (quyền), `vc_registry` (văn bằng). Tổng cộng 31 entry, 33 view.
- Gói ở `0x0ede7f6b…08e3`, **`upgrade_number` 2**, chính sách `compatible` (đọc `0x1::code::PackageRegistry` ngày 20/11).
- Quyền: **root** → **admin** → **issuer** → **sub-issuer** (tối đa một tầng, chỉ khi issuer có bit 32). Mọi vai trò trừ root cần DID đang ACTIVE.
- Root on-chain là **deployer** `0x0ede7f6b…` và hiện **không có** đề cử root nào (`get_pending_root = 0x0`).
- Trên chuỗi chỉ lưu hash và CID; trạng thái "hết hạn" được tính lúc đọc.
- Nâng cấp 2 thêm ba thứ: **C1** DID bị thu hồi là vĩnh viễn; **C2** xử lý VC theo lô; **C3** cấp lại VC có liên kết cũ ↔ mới.
- Kết luận: M-01…M-08, R-01…R-07 và C-03, C-06, C-07, C-08 **đã đóng**. Còn mở: **M-09** (vận hành, Cao), C-04/R-10, C-05, cùng một phần R-09. Tái phát nhẹ: C-01, C-02 (tài liệu). Mới từ đợt rà này: **R-11, R-12, C-09, C-10**. Không mục nào Nghiêm trọng.
- Trạng thái chuỗi ngày 20/11: 4 DID, 0 bản ghi vai trò, 0 VC.

## 2. Thành phần

| Module | Trách nhiệm | Entry | View |
|---|---|---|---|
| `did_registry` (4 entry · 9 view) | Vòng đời DID | `register_did` · `update_did_document` · `suspend_own_did` · `reactivate_own_did` | `resolve_did` · `resolve_did_by_owner` · `get_did(_by_owner)` · `has_active_did` · `total_dids` · `get_dids` · `get_owners` · `get_dids_paginated` |
| `authority` (13 · 13) | root, admin, issuer, uỷ quyền, kiểm duyệt DID | `init_delegation_registry` · `propose_root` · `accept_root` · `cancel_root_transfer` · `grant_admin` · `revoke_admin` · `approve_issuer` · `suspend/reactivate/revoke_issuer` · `admin_suspend/reactivate/revoke_did` | `is_active_issuer` · `is_active_admin` · `can_delegate` · `get_info` · `get_role` · `get_root_admin` · `get_pending_root` · `get_delegator` · `stats` · `total_roles` · `get_issuers` · `get_admins` · `get_roles_paginated` |
| `vc_registry` (13 · 11) | Vòng đời VC, xử lý lô, cấp lại | `init_replacement_registry` · `issue_vc` · `suspend_vc` · `revoke_vc` · `admin_suspend/reinstate/revoke_vc` · **`admin_suspend/revoke_vcs`** · **`delegator_suspend/revoke_vcs`** · **`reissue_vc`** · **`admin_link_replacement`** | `get_vc_by_id` · `get_vc_status` · `get_vc_id_by_hash` · `verify_integrity` · **`get_replacement`** · **`get_replaced`** · `get_counts` · `get_live_counts` · `total_vcs` · `get_vcs` · `get_vcs_paginated` |

Phụ thuộc: `vc_registry` → `authority` → `did_registry` (qua hàm `friend`). In **đậm** là hàm thêm ở nâng cấp 2.
Luồng chi tiết của từng hàm: [CONTRACT_FLOWS.md](CONTRACT_FLOWS.md).

## 3. Luồng

### 3.1 Quyền

```mermaid
flowchart TD
  P[Người publish] -->|init_module: root_admin=0x0 thì root = người publish| R((Root))
  R -->|propose_root: ứng viên khác 0x0, khác root, không giữ vai trò sống| PR[pending_root]
  PR -->|accept_root: đúng người được đề cử ký, kiểm lại xung đột| R2((Root mới))
  PR -->|cancel_root_transfer: phát sự kiện| R
  R -->|grant_admin: đích DID ACTIVE, không phải root, không là issuer sống| A[Admin ACTIVE]
  A -->|revoke_admin: chỉ root| AR[Admin REVOKED]
  AR -->|grant_admin: version+1| A
  R & A -->|approve_issuer: mask hợp lệ, hạn ở tương lai, bit 32 chỉ root cấp| I[Issuer ACTIVE]
  I -->|approve_issuer qua uỷ quyền: có bit 32, mask con ⊆ mask cha, hạn con ≤ hạn cha, đích chưa từng là issuer, kèm VC uỷ quyền| SI[Sub-issuer]
  I -->|suspend_issuer: admin hoặc cha hợp lệ| IS[Issuer SUSPENDED]
  IS -->|reactivate_issuer: chỉ admin| I
  I & IS -->|revoke_issuer: admin hoặc cha hợp lệ| IR[Issuer REVOKED]
  IR -->|approve_issuer: root hoặc admin, version+1| I
  I -.->|cha tạm ngưng, thu hồi, hết hạn hoặc được cấp lại: con mất quyền ngay| SI
```

"Sống" nghĩa là chưa bị thu hồi, **kể cả đang tạm ngưng**. Admin thường không khoá hay thu hồi được DID của root hoặc của admin còn sống (`authority.move:584-590`).
`admin_revoke_did` thu hồi luôn vai trò admin/issuer còn sống của địa chỉ (`authority.move:331-343`).

### 3.2 DID

```mermaid
stateDiagram-v2
  [*] --> ACTIVE: register_did, chuỗi did vnu kết thúc bằng địa chỉ chủ, tối đa 128 byte
  ACTIVE --> ACTIVE: update_did_document (expected_version)
  ACTIVE --> SUSPENDED_self: suspend_own_did
  SUSPENDED_self --> ACTIVE: reactivate_own_did (chỉ chủ)
  SUSPENDED_self --> SUSPENDED_admin: admin_suspend_did (tiếp quản)
  ACTIVE --> SUSPENDED_admin: admin_suspend_did
  SUSPENDED_admin --> ACTIVE: admin_reactivate_did
  ACTIVE --> REVOKED: admin_revoke_did, thu hồi luôn vai trò
  SUSPENDED_self --> REVOKED: admin_revoke_did
  SUSPENDED_admin --> REVOKED: admin_revoke_did
  REVOKED --> [*]: vĩnh viễn, register_did lại báo 2013 (C1)
```

Mỗi địa chỉ chỉ đăng ký DID **một lần trong đời** (`did_registry.move:141-145`). Chủ DID không có hàm tự thu hồi.

### 3.3 VC

```mermaid
stateDiagram-v2
  [*] --> ACTIVE: issue_vc / reissue_vc
  ACTIVE --> SUSPENDED: suspend_vc (issuer), admin_suspend_vc, admin_suspend_vcs, delegator_suspend_vcs
  SUSPENDED --> ACTIVE: admin_reinstate_vc (chỉ admin)
  ACTIVE --> EXPIRED: now ≥ expires_at, tính lúc đọc
  SUSPENDED --> EXPIRED: now ≥ expires_at, tính lúc đọc
  ACTIVE --> REVOKED: revoke_vc, admin_revoke_vc, các hàm revoke_vcs, thay thế (lý do replaced)
  SUSPENDED --> REVOKED: revoke_vc, admin_revoke_vc, các hàm revoke_vcs, admin_link_replacement
  EXPIRED --> REVOKED: vẫn thu hồi được
  REVOKED --> [*]
```

| Mũi tên | Điều kiện chặn (theo thứ tự kiểm) |
|---|---|
| `issue_vc` | holder ≠ issuer → `vc_type` đúng một bit → hai hash 32 byte → CID 10–128 byte → hạn ở tương lai → issuer hợp lệ (DID, vai trò, hạn, cha) và mask chứa `vc_type` → DID hai bên ACTIVE → `vc_id_hash` chưa dùng (`vc_registry.move:183-236`) |
| tự thu hồi / tự tạm ngưng | đúng issuer của VC, DID ACTIVE, vai trò ACTIVE; **không** xét hạn uỷ quyền và không xét cha (`authority.move:365-371`) |
| lô (C2) | 1–100 id tăng dần nghiêm ngặt; lỗi quyền thì abort cả lô; mục không chuyển được thì bỏ qua (`vc_registry.move:523-568`) |
| `reissue_vc` (C3) | issuer gốc hoặc cha hiện hành; VC cũ đang **ghi** ACTIVE (hết hạn vẫn được); chưa bị thay; cùng loại; đổi holder chỉ khi DID holder cũ không ACTIVE (`vc_registry.move:294-314`, `579-583`) |
| `admin_link_replacement` (C3) | admin; VC mới có id lớn hơn, đang hiệu lực, chưa thay cho VC nào; cùng các rào trên (`vc_registry.move:319-331`) |

## 4. Xung đột / không nhất quán

| # | Giữa | Mô tả (hiện tại) | Bằng chứng | Tác động | Trạng thái |
|---|---|---|---|---|---|
| C-01 | README ↔ chuỗi | README vẫn ghi `upgrade_number` 1, tx `0x9c14fd7c…`; chuỗi đang ở **2**. README cũng không nhắc `init_replacement_registry` | `contracts/README.md:13`; `PackageRegistry` ngày 20/11 | Người nâng cấp lần sau hiểu sai trạng thái gói | **tái phát** (nhẹ) |
| C-02 | Tài liệu bối cảnh ↔ thực tế | Ba con số test khác nhau (cây thư mục 234, mục lệnh 94, mục 5 là 288); `chain-probe` ghi "12 phép" (thực tế 21). Tài liệu dẫn tới `docs/SECURITY_REVIEW.md`, `CONTRACT_REFACTOR_REVIEW.md`, `RECOVERY_ANALYSIS.md`, nhưng ba tệp này không có trong `docs/`. `docs/CONTRACT_AUDIT.md` bị xoá ở cây làm việc (còn ở HEAD) | `git status docs/`; `ls docs/` | Phiên sau đọc bối cảnh sai, hoặc đi tìm tài liệu đã mất | **mở** (tài liệu) |
| C-03 | Hợp đồng ↔ `chain.ts` | Bảng dịch đã bắt theo mã. Phần còn sót tách thành C-09 | `frontend/src/lib/chain.ts:448` | — | đã đóng 13/11 |
| C-04 | On-chain ↔ offline (`stats`) | On-chain đếm **số địa chỉ từng được cấp**: gồm cả đã thu hồi, không gồm root, chỉ tăng khi `version == 1`. Offline đếm **vai trò hiện tại** `role IN ('admin','root')` | `authority.move:227,287,448-453`; `backend/src/chain/offline.ts:170`; `backend-go/internal/chain/offline.go:181` | Cùng ô `/stats`, hai chế độ cho hai số khác nhau | **mở** |
| C-05 | DID của giao diện ↔ hợp đồng | Ví sinh `did:vnu:<vai trò>:<địa chỉ>`. Từ C1, DID là **vĩnh viễn** cho mỗi địa chỉ, nên ai được đổi vai trò sẽ mang DID ghi sai vai trò mãi mãi. Nửa còn lại của mục cũ (đăng ký lại bằng chuỗi cũ) nay không còn, vì C1 cấm đăng ký lại | `frontend/src/lib/wallet.ts:194`; `did_registry.move:141-145` | DID ghi sai vai trò, không sửa được | **đã đóng 30/11/2026**: ví sinh `did:vnu:<địa chỉ>`, backend từ chối DID khác dạng (xem `DESIGN_ROLE_UNIFY.md`); DID cũ có đoạn giữa vẫn đọc được |
| C-06 | Quyết định #12 ↔ mã | Đường tự thu hồi nay kiểm **cả** DID lẫn vai trò | `authority.move:365-371` | — | đã đóng (cùng M-06) |
| C-07 | Lý do F-05 ↔ mã | C1 đảo ngược F-05: DID bị thu hồi là vĩnh viễn; lối thoát là ví mới + `reissue_vc` | `did_registry.move:124-145`; `vc_registry.move:294` | — | đã đóng |
| C-08 | Mã lỗi giữa các đường gọi | VC không tồn tại luôn trả 3001; người cấp không có vai trò trả 1011; chuỗi DID rỗng trả 2011 | `vc_registry.move:473`; `authority.move:515`; `did_registry.move:407` | — | đã đóng |
| **C-09** | Hợp đồng ↔ `chain.ts` | `ABORT_MESSAGES` có 52 mã, còn thiếu **1007** `E_ISSUER_NOT_SUSPENDED` (mã thật vẫn ném ra) và 4004 `E_INVALID_PAGE` (chỉ view ném) | `chain.ts:448`; `authority.move:607` | Admin bấm "kích hoạt lại" một issuer đang ACTIVE (ví dụ mở hai tab) thì thấy mã thô | **mới** (Thấp) |
| **C-10** | `errors.move` ↔ mã | 3007, 3008, 4002, 4003 khai báo mà không chỗ nào ném; 2001 không còn với tới sau C1 (là phần 0,39 % độ phủ còn thiếu). Không xoá được, vì hàm `public` của `errors` phải giữ khi nâng cấp | `errors.move:61-62,82-83`; `did_registry.move:149-152` | Bảng mã lỗi trong báo cáo có thể liệt kê lỗi không bao giờ xảy ra | **mới** (Thông tin) |

## 5. Rủi ro hợp đồng

### 5.1 Phát hiện cũ: trạng thái trên mã hiện tại

| Mã | Nội dung gốc (tóm tắt) | Trạng thái | Bằng chứng hiện tại |
|---|---|---|---|
| M-01 · R-01 | DID bị thu hồi thì tự đăng ký lại được và vai trò sống lại | **Đã sửa 2 lớp**: thu hồi DID kéo theo thu hồi vai trò (nâng cấp 1); không đăng ký lại được nữa (C1, nâng cấp 2) | `authority.move:331-343`; `did_registry.move:141-145`; đột biến C1-a, C1-b |
| M-02 · R-04 | Sub-issuer vẫn cấp VC khi cha mất quyền; cha không quản được con | **Đã sửa**: liên kết con → id bản ghi cha, kiểm lại ở mỗi lần dùng; cha tạm ngưng/thu hồi được con (không bật lại được); cha xử lý lô VC của con (C2) và cấp lại thay con (C3) | `authority.move:503-511,538-542,598,613-618`; `vc_registry.move:276-282,307` |
| M-03 | `cancel_root_transfer` không phát sự kiện | **Đã sửa** | `authority.move:209` |
| M-04 · R-05 | Một địa chỉ vừa root vừa issuer; kích hoạt lại issuer không kiểm xung đột | **Đã sửa**: "sống" gồm cả tạm ngưng, nên không phát sinh xung đột được trong lúc tạm ngưng; kiểm ở cả bốn cửa | `authority.move:183,195,221,277,640-647` |
| M-05 | Admin đã bị thu hồi không rẽ được sang nhánh issuer uỷ quyền | **Đã sửa** | `authority.move:552` |
| M-06 · R-03 | Issuer bị tạm ngưng/thu hồi (hoặc khoá bị lộ) vẫn tự thu hồi VC thật | **Đã sửa** | `authority.move:365-371`; `vc_registry.move:476-479` |
| M-07 · R-06 | Mask bằng 0 hoặc có bit lạ; issuer hết hạn ngay khi sinh | **Đã sửa** | `authority.move:263-264`; `constants.move` `is_valid_mask` |
| M-08 | Chủ tự khoá DID trước thì admin không khoá cưỡng chế được | **Đã sửa** (tiếp quản) | `did_registry.move:250-251,377-381` |
| I-03 | Hết hạn trong lúc tạm ngưng vẫn báo SUSPENDED | **Đã sửa**: báo EXPIRED | `vc_registry.move:433-439` |
| R-02 | Thu hồi issuer gian lận không vô hiệu VC; admin phải thu hồi từng cái | **Đã có công cụ**: `admin_revoke_vcs` ≤ 100 mục mỗi lô (C2). Thu hồi issuer vẫn **cố ý** không vô hiệu VC đã cấp | `vc_registry.move:267-273,523-568` |
| R-07 | DID không ép `did:vnu:` và không có trần độ dài | **Đã sửa** | `did_registry.move:403-418` |
| R-08 | Chiếm trước `vc_id_hash` (duy nhất toàn cục) | **Chấp nhận**: cần một issuer đã được duyệt cố tình phá | `vc_registry.move:200` |
| R-09 | Nâng cấp không chạy lại `init_module` | **Một phần**: `init_delegation_registry` và `init_replacement_registry` đã chạy, mã chịu được resource chưa tồn tại. `Move.toml` **chưa** ghi `upgrade_policy` tường minh (đang dựa vào mặc định `compatible`) | `authority.move:167-171,621`; `vc_registry.move:155-159,370`; `Move.toml` |
| R-10 | Không có bộ đếm vai trò đang hoạt động; `stats` dễ hiểu sai | **Mở** (cùng C-04) | `authority.move:448-453` |
| M-09 | Root = deployer, khoá dạng rõ, kiêm quyền nâng cấp | **Mở**: chưa đề cử root mới | `get_root_admin` = deployer, `get_pending_root` = `0x0` (20/11); có khoá ở `~/.vnu-trust-deployer/.movement/config.yaml` |

### 5.2 Rủi ro mới (rà phần C1–C3)

| Mã | Mức | Nhóm | Mô tả | Bằng chứng | Trạng thái |
|---|---|---|---|---|---|
| R-11 | Thấp | vòng đời | `reissue_vc` cho đổi holder khi DID holder cũ **không ACTIVE**, kể cả khi **chính chủ tự khoá** (`suspend_own_did`). Issuer (hoặc cha) chuyển được VC sang ví khác mà không cần admin, và hợp đồng không chứng minh ví mới cùng một người. Chủ mở khoá lại thì thấy VC đã bị thu hồi "replaced". `admin_link_replacement` dùng cùng rào này | `vc_registry.move:582`; test chỉ phủ ca **admin** khoá (`tests/review_reissue_test.move:390`), không có ca tự khoá | xác nhận (đọc mã) |
| R-12 | Thông tin | vòng đời | DID thu hồi là vĩnh viễn **kể cả khi admin thu hồi nhầm**: không có đường lùi. Địa chỉ đó mất danh tính và mọi vai trò mãi mãi; người dùng phải lập ví mới và cấp lại **từng** VC (`reissue_vc` không có bản lô). Admin thường thu hồi được DID của bất kỳ issuer nào | `did_registry.move:141-145,376`; `authority.move:331-343,589` | xác nhận; là đánh đổi có chủ đích của C1 |

Đã kiểm mà không thấy vấn đề: vòng lặp lô có trần 100 phần tử; `reissue_vc` gộp cấp mới, thu hồi cũ và ghi liên kết trong **một** giao dịch; bộ đếm "đang hiệu lực" giảm đúng khi thay thế; issuer cha đã hết hạn vẫn xử lý được lô VC của con (thu hồi dễ hơn cấp), nhưng **không** cấp lại được (`issue_internal` chặn).

## 6. Đề xuất khắc phục (chỉ các mục còn mở)

### M-09: tách khoá root
- **Sửa:** phương án (a) đã chốt: `propose_root(ví mới)` → ví mới `accept_root`. Quyền nâng cấp vẫn nằm ở deployer, nên tệp khoá vẫn là bí mật số một. Khi gói đã ổn định thì cân nhắc chuyển `immutable` (không lùi được).
- **Kiểm sau khi làm:** `get_root_admin` = ví mới, `get_pending_root` = `0x0`. Đường propose/accept đã có test Move.
- **Ảnh hưởng:** giao dịch thật, **người dùng tự chạy**; không đổi ABI.

### R-11: điều kiện đổi holder khi cấp lại
- **Sửa (chọn 1):**
  - (a) giữ nguyên, ghi rõ vào tài liệu và thêm test khẳng định hành vi;
  - (b) chỉ cho đổi holder khi DID cũ **REVOKED** hoặc **bị admin khoá**: thêm `public(friend) fun holder_lost(owner): bool` ở `did_registry` (`status == REVOKED || (status == SUSPENDED && suspended_by != owner)`), dùng thay `has_active_did` tại `vc_registry.move:582`.

  Nghiêng về **(b)**: đúng tinh thần C1, tức không ai tự tái lập danh tính mà không qua thủ tục.
- **Test cần thêm:** `reissue_to_new_wallet_after_holder_self_suspended`. Với (b), test này phải abort `3013`; ở mã hiện tại nó PASS (lỗi có thật).
- **Ảnh hưởng:** thêm hàm `friend` (tương thích); backend và giao diện không đổi; cần một lần nâng cấp (người dùng duyệt).

### C-05: định dạng DID
- **Sửa:** ví sinh `did:vnu:<địa chỉ>`, vai trò lấy từ chuỗi chứ không ghi vào DID. Hợp đồng không cần đổi, vì nó đã chấp nhận dạng này (`did_registry.move:403-418`).
- **Test:** `wallet-e2e` kiểm DID mới không chứa vai trò; `parity` không đổi.
- **Ảnh hưởng:** chỉ `frontend/src/lib/wallet.ts:194` và hai placeholder. Chuỗi mới có **4 DID**, nên đây là lúc rẻ nhất để đổi; DID cũ giữ nguyên vì không sửa được.

### C-04 · R-10: ngữ nghĩa `stats`
- **Sửa:** đổi nhãn giao diện thành "đã từng được cấp", **hoặc** sửa truy vấn offline cho cùng ngữ nghĩa (đếm địa chỉ riêng biệt từng có vai trò, không tính root).
- **Test:** thêm phép đối chiếu online/offline cho `/stats` vào `scripts/parity.mjs`.
- **Ảnh hưởng:** không publish.

### C-09 · C-10: bảng mã lỗi
- **Sửa:** thêm 1007 và 4004 vào `ABORT_MESSAGES`; mở rộng `chain-probe.mjs` để kiểm *mọi mã thật sự được ném* trong `sources/` đều có trong bảng. Ghi chú `// khong dung` cạnh 3007, 3008, 4002, 4003 trong `errors.move` (không đổi bytecode).
- **Ảnh hưởng:** không publish.

### C-01 · C-02 · R-09 (phần còn): tài liệu và cấu hình
- `contracts/README.md:13` → `upgrade_number` 2, tx `0xb40b5003…`, kèm `init_replacement_registry` tx `0xd8a99597…`.
- Thêm `upgrade_policy = "compatible"` tường minh vào `Move.toml`.
- Cập nhật tài liệu bối cảnh (số test, tài liệu đã mất).

## 7. Cần kiểm thêm

- Đột biến Move **25/25** là số của 13/11, chưa chạy lại hôm nay. Mã không đổi kể từ commit `4121903` nên kỳ vọng giữ nguyên.
- `movement move test` chưa chạy lại. Hôm nay mới **biên dịch** bằng `movement` (đạt, nên chú thích vẫn là ASCII).
- R-11: chưa có test cho ca chủ tự khoá rồi bị đổi holder. Đây là bước xác nhận đầu tiên nếu chọn (b).

## 8. Thứ tự đề xuất

1. **M-09**: mục Cao duy nhất còn mở; root và quyền nâng cấp chung một khoá dạng rõ.
2. **R-11**: chốt chính sách khi chuỗi còn rỗng VC; nếu chọn (b) thì gộp vào lần nâng cấp kế tiếp.
3. **C-05**: đổi định dạng DID ngay. DID là vĩnh viễn, càng để lâu càng nhiều DID sai nhãn.
4. **C-09, C-10, C-01, C-02, R-09**: tài liệu, bảng mã, `Move.toml`; không cần publish.
5. **C-04 / R-10**: nhãn hoặc truy vấn `/stats`.
6. **R-12, R-08**: ghi vào khoá luận làm giới hạn đã biết.

## 9. Lịch sử xử lý

| Đợt | Thời điểm | Nội dung | Bằng chứng lúc đó |
|---|---|---|---|
| Rà soát gốc | 13/11 sáng | Tìm R-01…R-10, C-01…C-08; xác nhận M-01…M-09 còn nguyên | 140 test · ABI 19/19 |
| Sửa tài liệu | 13/11 | C-01, C-02, C-03 (bảng dịch bắt theo mã hex) | `chain-probe` 15/15 |
| Nâng cấp 1 | 13/11, tx `0x9c14fd7c…` | M-01…M-08, R-01, R-03…R-07, C-08, I-03; `init_delegation_registry` | — |
| Nâng cấp 2 | 13/11 tối, tx `0xb40b5003…`; `init_replacement_registry` tx `0xd8a99597…` | C1 (DID thu hồi vĩnh viễn, đóng C-07), C2 (lô, đóng phần công cụ của R-02), C3 (cấp lại có liên kết) | 288 test · độ phủ 99,61 % · đột biến 25/25 · bytecode khớp |
| Rà soát lại | 20/11 | Bản này: đối chiếu mọi mục cũ với mã hiện tại; thêm R-11, R-12, C-09, C-10 | 288/288 · ABI 28/28 · bytecode 5/5 khớp chuỗi |
