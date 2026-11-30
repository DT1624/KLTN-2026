# Luồng logic chính của hợp đồng VNU-Trust

> Tài liệu này mô tả gói v1 (đã lưu trữ); gói đang dùng là `contracts-v2`.

Nguồn: [`archive/contracts-v1/sources/`](../archive/contracts-v1/sources/), gói `0x0ede7f6b…08e3`, `upgrade_number` 2.
Tổng: **31 hàm entry · 33 hàm view · 14 sự kiện**, chia ba module.

```
did_registry  ◄──friend──  authority  ◄──friend──  vc_registry
 (danh tính)               (ai có quyền gì)         (văn bằng)
utils: constants (bit loại văn bằng) · errors (mã lỗi)
```

**Loại văn bằng là bitmask:** 1 Cử nhân · 2 Thạc sĩ · 4 Tiến sĩ · 8 Bảng điểm · 16 Chứng chỉ
nhỏ · **32 Uỷ quyền** (chỉ root cấp được). Issuer giữ một *mask* (hợp nhiều bit), còn mỗi VC
mang **đúng một** bit, và bit đó phải nằm trong mask của issuer.

---

## 1. `did_registry`: vòng đời DID

```
register_did ─► ACTIVE ──suspend_own_did──► SUSPENDED(chủ khoá) ──reactivate_own_did──► ACTIVE
                  │    ──admin_suspend_did─► SUSPENDED(admin khoá) ─admin_reactivate_did─► ACTIVE
                  └──admin_revoke_did (từ ACTIVE hoặc SUSPENDED)──► REVOKED (vĩnh viễn)
```

| Hàm | Ai gọi | Làm gì → hiệu ứng | Điểm đặc biệt |
|---|---|---|---|
| [`register_did`](../archive/contracts-v1/sources/did_registry.move#L129) | chủ ví | Kiểm chuỗi DID, CID (10–128 byte), hash 32 byte → thêm `DIDRecord` ACTIVE, `version` 1, ghi 3 chỉ mục, phát `DIDRegisteredEvent` | Chuỗi DID phải có dạng `did:vnu:…<địa chỉ chủ>` (≤ 128 byte) nên không ai chiếm trước DID của người khác được. **Mỗi địa chỉ chỉ có một DID, suốt đời** (C1): DID đã thu hồi thì báo `2013`, còn DID đang có thì báo `2007` |
| [`update_did_document`](../archive/contracts-v1/sources/did_registry.move#L177) | chủ ví | Thay CID và hash của DID Document → `version + 1`, phát `DIDDocumentUpdatedEvent` | Chỉ khi DID đang ACTIVE. `expected_version` là khoá lạc quan: hai thiết bị cùng sửa thì bên sau báo `2009` |
| [`suspend_own_did`](../archive/contracts-v1/sources/did_registry.move#L208) | chủ ví | ACTIVE → SUSPENDED, `suspended_by` = chủ | Dùng khi nghi lộ khoá. Trong lúc khoá, mọi vai trò của địa chỉ đều tê liệt |
| [`reactivate_own_did`](../archive/contracts-v1/sources/did_registry.move#L221) | chủ ví | SUSPENDED → ACTIVE | Chỉ mở được khi **chính mình** khoá (`2010`) |
| `admin_suspend_did` / `admin_reactivate_did` / `admin_revoke_did` | *friend*, chỉ gọi qua `authority` | Đổi trạng thái → `DIDStatusChangedEvent` | **Tiếp quản** (M-08): admin khoá được cả DID mà chủ đã tự khoá, sau đó chỉ admin mở được. Ngược lại, admin không mở thay DID do chủ tự khoá (`2012`) |

Mọi thay đổi trạng thái đi qua **một** hàm [`set_status`](../archive/contracts-v1/sources/did_registry.move#L369):
REVOKED là trạng thái cuối, chỉ vào SUSPENDED từ ACTIVE (hoặc khi tiếp quản), chỉ vào ACTIVE từ SUSPENDED.

**View:** `resolve_did`, `resolve_did_by_owner`, `get_did`, `get_did_by_owner`, `has_active_did`,
`total_dids`, `get_dids` / `get_owners` (abort nếu vượt 500 bản ghi), `get_dids_paginated` (≤ 200 mỗi trang).
**Friend dùng chung:** `assert_owner_active`, `get_active_did_string`, `assert_valid_cid`.

---

## 2. `authority`: cây thẩm quyền

```
root ──grant_admin──► admin ──approve_issuer──► issuer ──approve_issuer──► sub-issuer
  └─────────approve_issuer (kể cả bit Uỷ quyền 32)────►┘   (chỉ khi có bit 32; tối đa 1 tầng)
```

**Dữ liệu:** `Authority` gồm `root_admin`, `pending_root`, `roles` (mọi bản ghi từng tạo, id
tăng dần, **không bao giờ xoá**), hai chỉ mục `admins` / `issuers` (địa chỉ → id bản ghi
hiện hành) và các bộ đếm. `DelegationRegistry` lưu sub-issuer → id bản ghi của issuer cha.

**Năm bất biến:** (1) mỗi địa chỉ giữ tối đa **một** vai trò còn sống. (2) Mọi vai trò trừ
root cần DID ACTIVE. (3) Sub-issuer chỉ hợp lệ khi **bản ghi** cha còn hợp lệ. (4) Thu hồi
DID là thu hồi luôn vai trò. (5) Cấp lại thì tạo bản ghi mới (`version + 1`), bản cũ giữ làm vết.

### 2.1 Khởi tạo và chuyển root

| Hàm | Ai gọi | Làm gì | Điểm đặc biệt |
|---|---|---|---|
| `init_module` | lúc publish | Tạo `Authority` và `DelegationRegistry` | `root_admin = 0x0` thì **người publish** thành root (F-00). Gói triển khai theo object: root = `root_admin` truyền lúc publish (`deploy.sh` không cho 0x0), **không** phải người publish; `@vnu` là địa chỉ object |
| [`init_delegation_registry`](../archive/contracts-v1/sources/authority.move#L167) | `@vnu`, một lần | Tạo `DelegationRegistry` sau nâng cấp | `init_module` không chạy lại khi nâng cấp |
| [`propose_root`](../archive/contracts-v1/sources/authority.move#L178) | root | Đặt `pending_root`, phát `RootTransferProposedEvent` | Quyền **chưa** đổi. Người nhận không được là `0x0`, không trùng root, không giữ vai trò nào |
| [`accept_root`](../archive/contracts-v1/sources/authority.move#L189) | người được đề cử | Đổi `root_admin`, xoá đề cử, phát `RootTransferredEvent` | Chữ ký của người nhận là bằng chứng họ giữ khoá. Kiểm lại xung đột vai trò vì trạng thái có thể đã đổi từ lúc đề cử |
| [`cancel_root_transfer`](../archive/contracts-v1/sources/authority.move#L202) | root | Xoá đề cử | — |

### 2.2 Admin

| Hàm | Ai gọi | Làm gì | Điểm đặc biệt |
|---|---|---|---|
| [`grant_admin`](../archive/contracts-v1/sources/authority.move#L216) | root | Tạo bản ghi admin ACTIVE, phát `AdminGrantedEvent` | Đích phải có DID ACTIVE, không phải root, không đang là issuer. Cấp lại sau khi bị thu hồi thì `version + 1`; `admin_count` chỉ tăng ở lần đầu |
| [`revoke_admin`](../archive/contracts-v1/sources/authority.move#L234) | root | Bản ghi → REVOKED, phát `AdminRevokedEvent` | Admin chỉ có hai trạng thái ACTIVE/REVOKED, không có tạm ngưng |

### 2.3 Issuer

| Hàm | Ai gọi | Làm gì | Điểm đặc biệt |
|---|---|---|---|
| [`approve_issuer`](../archive/contracts-v1/sources/authority.move#L253) | root · admin · issuer có bit 32 | Tạo bản ghi issuer, ghi liên kết cha (nếu cấp qua uỷ quyền), phát `IssuerApprovedEvent` | **Root** cấp được mọi mask. **Admin** cấp được mọi mask trừ bit 32. **Issuer uỷ quyền**: mask phải là tập con của mask mình (nên không có bit 32), hạn không vượt hạn mình, chỉ cấp cho địa chỉ **chưa từng** là issuer (không được hồi sinh issuer đã bị admin thu hồi), và bắt buộc kèm VC uỷ quyền (CID + hash 32 byte) |
| [`suspend_issuer`](../archive/contracts-v1/sources/authority.move#L302) | admin, hoặc cha hợp lệ của sub | ACTIVE → SUSPENDED | — |
| [`reactivate_issuer`](../archive/contracts-v1/sources/authority.move#L307) | **chỉ admin** | SUSPENDED → ACTIVE | Issuer cha tự ngưng rồi tự bật lại sub thì là né kiểm soát |
| [`revoke_issuer`](../archive/contracts-v1/sources/authority.move#L312) | admin, hoặc cha hợp lệ của sub | → REVOKED (cuối) | Muốn quay lại thì phải `approve_issuer` thành bản ghi mới |

Cả ba hàm đổi trạng thái dùng chung [`set_issuer_status`](../archive/contracts-v1/sources/authority.move#L592) và đều phát `IssuerStatusChangedEvent`.

### 2.4 Kiểm duyệt DID (admin)

| Hàm | Làm gì | Điểm đặc biệt |
|---|---|---|
| [`admin_suspend_did`](../archive/contracts-v1/sources/authority.move#L318) / [`admin_reactivate_did`](../archive/contracts-v1/sources/authority.move#L324) | Kiểm quyền rồi gọi sang `did_registry` | [`assert_can_moderate_did`](../archive/contracts-v1/sources/authority.move#L584): không ai đụng được DID của root; admin thường không đụng được DID của admin còn sống, nếu không thì lách được luật "chỉ root thu hồi admin" (`1018`) |
| [`admin_revoke_did`](../archive/contracts-v1/sources/authority.move#L331) | Thu hồi DID, **kèm** thu hồi vai trò admin/issuer còn sống của địa chỉ đó | Bất biến 4 (M-01). Sub-issuer của issuer bị thu hồi mất quyền **tự động** (xem 2.5) |

### 2.5 Đánh giá quyền: cơ chế lõi

Các hàm đánh giá **trả về mã lỗi** (0 = hợp lệ) thay vì abort, nên view và assert dùng chung
một logic và không bao giờ lệch nhau:

| Hàm nội bộ | Câu hỏi nó trả lời |
|---|---|
| [`admin_error`](../archive/contracts-v1/sources/authority.move#L491) | Là root, hoặc admin ACTIVE có DID ACTIVE? Root **không cần DID** |
| [`own_issuer_error`](../archive/contracts-v1/sources/authority.move#L525) | DID ACTIVE, bản ghi ACTIVE, chưa hết hạn? |
| [`issuer_error`](../archive/contracts-v1/sources/authority.move#L503) | Điều trên, cộng: nếu là sub thì **bản ghi cha** còn hợp lệ? |
| [`parent_error`](../archive/contracts-v1/sources/authority.move#L538) | Id cha đã lưu có còn là bản ghi **hiện hành** của cha không? |
| [`delegator_error`](../archive/contracts-v1/sources/authority.move#L514) | Issuer hợp lệ **và** có bit 32? |

**Điểm đặc biệt:** quyền của sub-issuer được tính **lại ở mỗi lần dùng** qua id bản ghi cha. Khi
cha bị tạm ngưng, thu hồi, hết hạn, hay được cấp lại thành bản ghi mới, mọi sub của bản ghi cũ
mất quyền ngay, chi phí O(1), không cần vòng lặp lan truyền.

**Friend cho `vc_registry`:** `assert_is_active_admin`, `assert_is_active_issuer(vc_type)`,
`assert_can_manage_own_vcs` (DID ACTIVE + vai trò ACTIVE, **không** xét hạn và không xét cha),
`is_current_parent`.

**View:** `is_active_issuer`, `is_active_admin`, `can_delegate`, `get_info`, `get_role`,
`get_root_admin`, `get_pending_root`, `get_delegator`, `stats`, `total_roles`, `get_issuers`,
`get_admins`, `get_roles_paginated`.

---

## 3. `vc_registry`: vòng đời văn bằng

```
issue_vc ─► ACTIVE ──suspend_vc / admin_suspend_vc──► SUSPENDED ──admin_reinstate_vc (chỉ admin)──► ACTIVE
ACTIVE | SUSPENDED ──revoke_vc / admin_revoke_vc──► REVOKED (vĩnh viễn)
ACTIVE | SUSPENDED ──(now ≥ expires_at)──► EXPIRED   ← chỉ TÍNH lúc đọc, không ghi
```

Trên chuỗi chỉ lưu **hash và CID**. Nội dung (đã mã hoá) nằm trên IPFS, `vc_id` cũng chỉ lưu
dạng SHA3-256.

### 3.1 Cấp và đổi trạng thái từng VC

| Hàm | Ai gọi | Làm gì → hiệu ứng | Điểm đặc biệt |
|---|---|---|---|
| [`issue_vc`](../archive/contracts-v1/sources/vc_registry.move#L170) | issuer | Tạo `VCRecord` ACTIVE, ghi `hash_to_id`, tăng 4 bộ đếm, phát `VCIssuedEvent` (giao diện đọc `id` từ đây) | Kiểm rẻ trước, đắt sau: không tự cấp cho mình → đúng một bit → hash 32 byte → CID → hạn ở tương lai → quyền issuer với loại đó → DID hai bên ACTIVE → `vc_id_hash` chưa dùng. **DID lấy từ địa chỉ, không nhận từ tham số** |
| [`suspend_vc`](../archive/contracts-v1/sources/vc_registry.move#L239) | issuer của VC | ACTIVE → SUSPENDED | Issuer **không** tự bật lại được |
| [`revoke_vc`](../archive/contracts-v1/sources/vc_registry.move#L244) | issuer của VC | → REVOKED | Vẫn được khi uỷ quyền đã hết hạn hoặc VC đã hết hạn (*thu hồi dễ hơn cấp*). Nhưng issuer bị admin tạm ngưng/thu hồi, hoặc DID không ACTIVE, thì **không** được (M-06): kẻ cầm khoá lộ không phá được văn bằng thật |
| [`admin_suspend_vc`](../archive/contracts-v1/sources/vc_registry.move#L248) · [`admin_reinstate_vc`](../archive/contracts-v1/sources/vc_registry.move#L253) · [`admin_revoke_vc`](../archive/contracts-v1/sources/vc_registry.move#L257) | root/admin | Như trên, áp cho mọi VC | Chỉ admin được kích hoạt lại; issuer tự ngưng rồi tự bật thì là né kiểm toán |

Luồng chung: [`set_status`](../archive/contracts-v1/sources/vc_registry.move#L470) → [`assert_vc_transition`](../archive/contracts-v1/sources/vc_registry.move#L510) → [`write_status`](../archive/contracts-v1/sources/vc_registry.move#L486) (cập nhật bộ đếm "đang hiệu lực", phát `VCStatusChangedEvent`).
**Luật chuyển:** REVOKED là cuối · EXPIRED chỉ còn đi được sang REVOKED · vào SUSPENDED chỉ từ ACTIVE · vào ACTIVE chỉ từ SUSPENDED.

### 3.2 Xử lý theo lô (C2)

| Hàm | Ai gọi | Phạm vi |
|---|---|---|
| [`admin_suspend_vcs`](../archive/contracts-v1/sources/vc_registry.move#L267) / [`admin_revoke_vcs`](../archive/contracts-v1/sources/vc_registry.move#L271) | admin | mọi VC |
| [`delegator_suspend_vcs`](../archive/contracts-v1/sources/vc_registry.move#L276) / [`delegator_revoke_vcs`](../archive/contracts-v1/sources/vc_registry.move#L280) | issuer cha | chỉ VC do sub-issuer **của mình** cấp |

Thân chung là [`batch_set_status`](../archive/contracts-v1/sources/vc_registry.move#L523), chạy **hai lượt**:
1. **Kiểm hết, chưa ghi gì:** 1–100 id, **tăng dần nghiêm ngặt** (chặn trùng trong O(n)), mỗi id tồn tại, người gọi có quyền. Một lỗi phân quyền là abort **cả lô**.
2. **Ghi:** mục nào không chuyển được (đã thu hồi, đã ở trạng thái đích, hết hạn khi đang muốn tạm ngưng) thì **bỏ qua**, không abort. Phát `VCBatchProcessedEvent { changed, skipped }`, mỗi mục còn có `VCStatusChangedEvent` riêng.

Lô không có thao tác kích hoạt lại; việc đó vẫn chỉ admin làm, từng VC một.

### 3.3 Cấp lại có liên kết (C3)

| Hàm | Ai gọi | Làm gì | Điểm đặc biệt |
|---|---|---|---|
| [`init_replacement_registry`](../archive/contracts-v1/sources/vc_registry.move#L155) | `@vnu`, một lần | Tạo `ReplacementRegistry` | Chưa gọi thì hai hàm dưới báo `4007` |
| [`reissue_vc`](../archive/contracts-v1/sources/vc_registry.move#L294) | issuer gốc **hoặc** cha hiện hành của issuer gốc | **Trong một giao dịch:** cấp VC mới (qua đủ mọi rào của `issue_vc`), thu hồi VC cũ với lý do `"replaced"`, ghi liên kết hai chiều, phát `VCReplacedEvent` | VC cũ phải đang **ghi** là ACTIVE (đã hết hạn vẫn được). VC đang bị tạm ngưng hay đã thu hồi thì không tự cấp lại được, nếu không issuer "làm mềm" được quyết định của admin. Cùng loại văn bằng, chưa từng bị thay. **Đổi sang ví mới chỉ khi DID của holder cũ không còn ACTIVE** (`3013`) |
| [`admin_link_replacement`](../archive/contracts-v1/sources/vc_registry.move#L319) | admin | Nối VC cũ ↔ VC mới do issuer khác cấp bằng `issue_vc`; thu hồi VC cũ nếu chưa | Dùng khi issuer gốc đã mất quyền. VC mới phải có id lớn hơn, đang hiệu lực, cùng loại, chưa thay cho VC nào |

### 3.4 View

| View | Trả về | Ghi chú |
|---|---|---|
| `get_vc_by_id` · `get_vc_status` | Bản ghi / trạng thái **có hiệu lực** (đã tính hết hạn) | Không abort khi VC hết hạn hay bị thu hồi; bên xác minh tự đánh giá |
| [`verify_integrity`](../archive/contracts-v1/sources/vc_registry.move#L359) | `true` khi VC tồn tại **và** đang hiệu lực **và** `claimed_hash` khớp bản neo | Nền của bước xác minh 7 "nội dung khớp chuỗi" |
| `get_replacement` · `get_replaced` | Liên kết cũ → mới / mới → cũ | Không abort khi chưa khởi tạo registry |
| `get_vc_id_by_hash`, `get_counts`, `get_live_counts`, `total_vcs`, `get_vcs`, `get_vcs_paginated` | tra cứu và thống kê | `live_count` chỉ là **cận trên**, vì VC hết hạn không được trừ |

---

## 4. Luồng nghiệp vụ đầu-cuối

1. **Publish** → người publish thành root.
2. Mọi tác nhân (admin, issuer, holder) **`register_did`**.
3. Root **`grant_admin`**.
4. Admin/root **`approve_issuer`** (riêng bit 32 thì chỉ root cấp được).
5. Issuer có bit 32 **`approve_issuer`** cho sub-issuer, kèm VC uỷ quyền.
6. Issuer **`issue_vc`** cho holder.
7. Người xác minh: `resolve_did` → `get_vc_by_id` → `verify_integrity`.
8. Sự cố: tạm ngưng/thu hồi từng VC hoặc theo lô; lộ khoá thì `admin_revoke_did` rồi `reissue_vc` sang ví mới.

## 5. Các điểm thiết kế đáng chú ý

| Điểm | Ở đâu |
|---|---|
| **Thu hồi dễ hơn cấp**, nhưng khoá đã bị admin chặn thì không phá được văn bằng | `assert_can_manage_own_vcs` |
| **Chuyển root hai bước**: người nhận phải tự ký | `propose_root` → `accept_root` |
| **Không xoá bản ghi**: cấp lại thì `version + 1`, bản cũ là vết kiểm toán | `roles`, `dids` |
| **Hết hạn tính lười** lúc đọc, không cần giao dịch | `effective_status` |
| **Quyền sub-issuer kiểm trực tiếp** qua id bản ghi cha, O(1), không lan truyền | `parent_error` |
| **Một hàm đánh giá dùng chung** cho view và assert | `*_error` trả mã lỗi |
| **DID gắn với địa chỉ** bằng hậu tố, mỗi địa chỉ một DID suốt đời | `assert_valid_did_string`, C1 |
| **Bộ đếm không bao giờ chặn thu hồi**: giảm dưới 0 thì giữ 0 | `decrement` |
| **Tương thích nâng cấp**: resource mới có entry `init_*` riêng, code chịu được registry chưa tồn tại | `parent_role_of`, `get_replacement` |
| **Trần chống cạn gas**: view liệt kê ≤ 500 · trang ≤ 200 · lô ≤ 100 | `MAX_*` |

**Mã lỗi** ([`errors.move`](../archive/contracts-v1/sources/utils/errors.move)): `1xxx` authority · `2xxx` DID ·
`3xxx` VC · `4xxx` chung. `vm_status` trên chuỗi chỉ có mã hex (vd `0x3f6` = 1014), không kèm tên lỗi.
