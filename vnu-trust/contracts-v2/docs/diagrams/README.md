# So do kien truc hop dong Move - VNU-Trust v2

Goi `vnu-contracts-v2` 1.0.0, 6 module: `authority`, `did_registry`, `vc_anchor`, `status_list`, `errors`, `constants`. Goi v2 thay `vc_registry` cua goi v1 (luu tung VC tren chuoi)
bang **`vc_anchor`** (neo goc Merkle theo lo) va **`status_list`** (trang thai tung chi so theo
W3C Bitstring Status List). Chuoi khong biet holder cua van bang nao.

Toan bo tai lieu nay **sinh tu `sources/*.move`**, khong lay tu `tests/` va khong lay tu
ham `#[test_only]`. Nguon du lieu duy nhat la [`inventory.json`](inventory.json);
so do, bang tra cuu va trang xem deu sinh lai duoc bang `gen/`:

```bash
cd docs/diagrams/gen
python3 build.py     # -> ../inventory.json  (co buoc TU KIEM dem `fun` bang grep)
python3 mmd.py       # -> ../mmd/*.mmd  (+ gen/mermaid.json)
python3 readme.py    # -> ../README.md
MMDC=<...>/node_modules/.bin/mmdc PPTR=<...>/pptr.json ./render.sh   # ../mmd/*.mmd -> ../svg/*.svg
python3 html.py      # -> ../index.html  (nhung moi SVG trong ../svg/)
```

Thu tu dung: `build` -> `mmd` -> `render.sh` -> `html` (vi `html.py` nhung SVG da
render vao trang xem) va `readme` bat cu luc nao sau `build` va `mmd`. `render.sh` nhan them
ten tep de chi render lai mot vai so do, vd `./render.sh 00-overview 30-data-model`.
Chay khong tham so thi render tat ca va xoa SVG mo coi (khong con `.mmd` tuong ung).

**Cach chong chu bi cat.** `render.sh` render voi `gen/mermaid.json`: `htmlLabels:false`, font
monospace 14 px. Nhan thanh `<text>` SVG (khong con `<foreignObject>`), chi ngat dong o `<br/>`,
nen `mmd.py` TU ngat moi nhan node / note (toi da 38 ky tu moi dong; nhan canh toi da 30;
ten dai nhu `did_registry::admin_revoke_did` ngat sau `::`).
Khong dung hau xu ly SVG: nhan la `<text>` nen khong bi cat.
Khong dung thuc the HTML (`&lt;`, `&amp;`) trong nhan vi che do nhan SVG co the hien nguyen van;
`<`, `>`, `&` duoc doi sang ky tu Unicode / tu thuong. Dat `VNU_ELK=1` khi chay `mmd.py` neu muon
bat lai bo ve ELK.

Bo cuc thu muc:

```
docs/diagrams/
|-- README.md        tep nay: bang tra cuu + canh bao
|-- index.html       trang xem tong hop, MOT tep tu chua (mo bang file:// cung chay)
|-- inventory.json   du lieu goc, moi thu khac sinh ra tu day
|-- mmd/             53 tep nguon Mermaid
|-- svg/             54 tep SVG da render
`-- gen/             bo sinh (python3) + mermaid.json + render.sh
```

## 1. So lieu

| Muc | So luong |
|---|---|
| Module (trong `sources/`) | 6 |
| Ham (khong tinh `#[test_only]`) | 161 |
| `public entry` | 23 |
| `#[view]` | 28 |
| Struct (gom 5 resource `has key`) | 9 |
| Event (`#[event]`) | 14 |
| Ma abort (hang so trong `vnu::errors`) | 51 |

Phan bo theo module:

| Module | Tep | Ham | entry | view | friend | public | private | Struct | Event |
|---|---|---|---|---|---|---|---|---|---|
| `authority` | `sources/authority.move` | 55 | 13 | 13 | 4 | 0 | 25 | 3 | 7 |
| `did_registry` | `sources/did_registry.move` | 24 | 4 | 9 | 5 | 0 | 6 | 2 | 3 |
| `vc_anchor` | `sources/vc_anchor.move` | 7 | 3 | 3 | 0 | 0 | 1 | 2 | 3 |
| `status_list` | `sources/status_list.move` | 19 | 3 | 3 | 4 | 1 | 8 | 2 | 1 |
| `errors` | `sources/utils/errors.move` | 51 | 0 | 0 | 0 | 51 | 0 | 0 | 0 |
| `constants` | `sources/utils/constants.move` | 5 | 0 | 0 | 0 | 5 | 0 | 0 | 0 |

Dia chi co ten (`Move.toml`): `vnu = "_"`, `root_admin = "_"` - dien luc publish.
`root_admin = 0x0` thi `init_module` lay **chinh nguoi publish** lam root (F-00).
Phu thuoc ngoai duy nhat: `AptosFramework`
(`movementlabsxyz/aptos-core.git`, rev `movement`, subdir `aptos-move/framework/aptos-framework`).

## 2. So do

### Tong quan

| So do | Noi dung |
|---|---|
| [SVG](svg/00-overview.svg) &middot; [mmd](mmd/00-overview.mmd) | 6 module, canh goi thuc giua cac module (lay tu `calls`), `use` sang errors / constants, `friend` ghi trong nhan node |
| [SVG](svg/30-data-model.svg) &middot; [mmd](mmd/30-data-model.mmd) | `classDiagram`: 9 struct, abilities, quan he chua/so huu, resource nao luu tai dau |

### Call graph theo module

Mau theo visibility: do = `public entry`, xanh dam = `public`, xanh nhat = `public` co
`#[view]`, cam = `public(friend)`, xam = `private`, vien net dut = `inline`, vang = node rut
gon cua module khac trong goi. Loi goi framework **khong** ve tren so do - xem bang tra cuu
muc 4.

| So do | Nhom nghiep vu |
|---|---|
| [SVG](svg/10-callgraph-authority-khoi-tao-va-root.svg) &middot; [mmd](mmd/10-callgraph-authority-khoi-tao-va-root.mmd) | `authority` - Khoi tao va chuyen quyen root |
| [SVG](svg/10-callgraph-authority-admin.svg) &middot; [mmd](mmd/10-callgraph-authority-admin.mmd) | `authority` - Cap va thu hoi admin, kiem duyet DID |
| [SVG](svg/10-callgraph-authority-issuer-va-uy-quyen.svg) &middot; [mmd](mmd/10-callgraph-authority-issuer-va-uy-quyen.mmd) | `authority` - Issuer, sub-issuer va uy quyen |
| [SVG](svg/10-callgraph-authority-rao-va-view.svg) &middot; [mmd](mmd/10-callgraph-authority-rao-va-view.mmd) | `authority` - Rao quyen cho vc_anchor / status_list va cac view |
| [SVG](svg/10-callgraph-did_registry-vong-doi.svg) &middot; [mmd](mmd/10-callgraph-did_registry-vong-doi.mmd) | `did_registry` - Vong doi DID: dang ky, cap nhat, khoa, thu hoi |
| [SVG](svg/10-callgraph-did_registry-view.svg) &middot; [mmd](mmd/10-callgraph-did_registry-view.mmd) | `did_registry` - Cac view tra cuu DID |
| [SVG](svg/10-callgraph-vc_anchor.svg) &middot; [mmd](mmd/10-callgraph-vc_anchor.mmd) | `vc_anchor` - Neo lo, cap lai, thu hoi lo va view |
| [SVG](svg/10-callgraph-status_list-doi-trang-thai.svg) &middot; [mmd](mmd/10-callgraph-status_list-doi-trang-thai.mmd) | `status_list` - Doi trang thai (entry + change) |
| [SVG](svg/10-callgraph-status_list-rao-va-bitstring.svg) &middot; [mmd](mmd/10-callgraph-status_list-rao-va-bitstring.mmd) | `status_list` - Rao quyen va bitstring |
| [SVG](svg/10-callgraph-status_list-view.svg) &middot; [mmd](mmd/10-callgraph-status_list-view.mmd) | `status_list` - View |
| [SVG](svg/10-callgraph-errors.svg) &middot; [mmd](mmd/10-callgraph-errors.mmd) | `errors` - Accessor ma loi (khong goi ai, khong ai goi trong goi) |
| [SVG](svg/10-callgraph-constants.svg) &middot; [mmd](mmd/10-callgraph-constants.mmd) | `constants` - Hang so va vi tu inline |

`authority` (55 ham), `did_registry` (24 ham), `status_list` (19 ham) duoc tach theo nhom nghiep vu; cac module con lai (`vc_anchor` (7 ham), `errors` (51 ham), `constants` (5 ham)) co mot so do moi module.
Ham tro giup dung chung xuat hien trong nhieu nhom - co y, de tung so do doc duoc doc lap.

### Luong tung entry function

Moi `public entry` mot so do `flowchart TD`: nguoi goi -> tung `assert!` (nhanh **khong dat**
di sang node ABORT kem ma loi) -> thay doi trang thai -> event -> ket qua.

| Entry function | Module | So do |
|---|---|---|
| `accept_root` | `authority` | [SVG](svg/20-flow-authority__accept_root.svg) &middot; [mmd](mmd/20-flow-authority__accept_root.mmd) |
| `admin_reactivate_did` | `authority` | [SVG](svg/20-flow-authority__admin_reactivate_did.svg) &middot; [mmd](mmd/20-flow-authority__admin_reactivate_did.mmd) |
| `admin_revoke_did` | `authority` | [SVG](svg/20-flow-authority__admin_revoke_did.svg) &middot; [mmd](mmd/20-flow-authority__admin_revoke_did.mmd) |
| `admin_suspend_did` | `authority` | [SVG](svg/20-flow-authority__admin_suspend_did.svg) &middot; [mmd](mmd/20-flow-authority__admin_suspend_did.mmd) |
| `approve_issuer` | `authority` | [SVG](svg/20-flow-authority__approve_issuer.svg) &middot; [mmd](mmd/20-flow-authority__approve_issuer.mmd) |
| `cancel_root_transfer` | `authority` | [SVG](svg/20-flow-authority__cancel_root_transfer.svg) &middot; [mmd](mmd/20-flow-authority__cancel_root_transfer.mmd) |
| `grant_admin` | `authority` | [SVG](svg/20-flow-authority__grant_admin.svg) &middot; [mmd](mmd/20-flow-authority__grant_admin.mmd) |
| `init_delegation_registry` | `authority` | [SVG](svg/20-flow-authority__init_delegation_registry.svg) &middot; [mmd](mmd/20-flow-authority__init_delegation_registry.mmd) |
| `propose_root` | `authority` | [SVG](svg/20-flow-authority__propose_root.svg) &middot; [mmd](mmd/20-flow-authority__propose_root.mmd) |
| `reactivate_issuer` | `authority` | [SVG](svg/20-flow-authority__reactivate_issuer.svg) &middot; [mmd](mmd/20-flow-authority__reactivate_issuer.mmd) |
| `revoke_admin` | `authority` | [SVG](svg/20-flow-authority__revoke_admin.svg) &middot; [mmd](mmd/20-flow-authority__revoke_admin.mmd) |
| `revoke_issuer` | `authority` | [SVG](svg/20-flow-authority__revoke_issuer.svg) &middot; [mmd](mmd/20-flow-authority__revoke_issuer.mmd) |
| `suspend_issuer` | `authority` | [SVG](svg/20-flow-authority__suspend_issuer.svg) &middot; [mmd](mmd/20-flow-authority__suspend_issuer.mmd) |
| `reactivate_own_did` | `did_registry` | [SVG](svg/20-flow-did_registry__reactivate_own_did.svg) &middot; [mmd](mmd/20-flow-did_registry__reactivate_own_did.mmd) |
| `register_did` | `did_registry` | [SVG](svg/20-flow-did_registry__register_did.svg) &middot; [mmd](mmd/20-flow-did_registry__register_did.mmd) |
| `suspend_own_did` | `did_registry` | [SVG](svg/20-flow-did_registry__suspend_own_did.svg) &middot; [mmd](mmd/20-flow-did_registry__suspend_own_did.mmd) |
| `update_did_document` | `did_registry` | [SVG](svg/20-flow-did_registry__update_did_document.svg) &middot; [mmd](mmd/20-flow-did_registry__update_did_document.mmd) |
| `reinstate` | `status_list` | [SVG](svg/20-flow-status_list__reinstate.svg) &middot; [mmd](mmd/20-flow-status_list__reinstate.mmd) |
| `revoke` | `status_list` | [SVG](svg/20-flow-status_list__revoke.svg) &middot; [mmd](mmd/20-flow-status_list__revoke.mmd) |
| `suspend` | `status_list` | [SVG](svg/20-flow-status_list__suspend.svg) &middot; [mmd](mmd/20-flow-status_list__suspend.mmd) |
| `admin_revoke_root` | `vc_anchor` | [SVG](svg/20-flow-vc_anchor__admin_revoke_root.svg) &middot; [mmd](mmd/20-flow-vc_anchor__admin_revoke_root.mmd) |
| `anchor_batch` | `vc_anchor` | [SVG](svg/20-flow-vc_anchor__anchor_batch.svg) &middot; [mmd](mmd/20-flow-vc_anchor__anchor_batch.mmd) |
| `reissue` | `vc_anchor` | [SVG](svg/20-flow-vc_anchor__reissue.svg) &middot; [mmd](mmd/20-flow-vc_anchor__reissue.mmd) |

Them cac ham **noi bo** co luong du phuc tap de co so do rieng (entry chuyen tiep sang chung):

| Ham noi bo | So do |
|---|---|
| `authority::admin_error` | [SVG](svg/20-flow-authority__admin_error.svg) &middot; [mmd](mmd/20-flow-authority__admin_error.mmd) |
| `authority::approver_parent_role` | [SVG](svg/20-flow-authority__approver_parent_role.svg) &middot; [mmd](mmd/20-flow-authority__approver_parent_role.mmd) |
| `authority::own_issuer_error` | [SVG](svg/20-flow-authority__own_issuer_error.svg) &middot; [mmd](mmd/20-flow-authority__own_issuer_error.mmd) |
| `authority::set_issuer_status` | [SVG](svg/20-flow-authority__set_issuer_status.svg) &middot; [mmd](mmd/20-flow-authority__set_issuer_status.mmd) |
| `did_registry::set_status` | [SVG](svg/20-flow-did_registry__set_status.svg) &middot; [mmd](mmd/20-flow-did_registry__set_status.mmd) |
| `status_list::assert_can_change` | [SVG](svg/20-flow-status_list__assert_can_change.svg) &middot; [mmd](mmd/20-flow-status_list__assert_can_change.mmd) |
| `status_list::can_apply` | [SVG](svg/20-flow-status_list__can_apply.svg) &middot; [mmd](mmd/20-flow-status_list__can_apply.mmd) |
| `status_list::change` | [SVG](svg/20-flow-status_list__change.svg) &middot; [mmd](mmd/20-flow-status_list__change.mmd) |
| `status_list::mark_used` | [SVG](svg/20-flow-status_list__mark_used.svg) &middot; [mmd](mmd/20-flow-status_list__mark_used.mmd) |
| `status_list::revoke_for_reissue` | [SVG](svg/20-flow-status_list__revoke_for_reissue.svg) &middot; [mmd](mmd/20-flow-status_list__revoke_for_reissue.mmd) |

### Vong doi

| So do | Doi tuong |
|---|---|
| [SVG](svg/40-lifecycle-did.svg) &middot; [mmd](mmd/40-lifecycle-did.mmd) | `DIDRecord.status`: ACTIVE / SUSPENDED (chu khoa hay admin khoa la hai nhanh khac nhau) / REVOKED vinh vien |
| [SVG](svg/40-lifecycle-vc-index.svg) &middot; [mmd](mmd/40-lifecycle-vc-index.mmd) | mot chi so trong `status_list`: chua cap -> ACTIVE -> SUSPENDED / REVOKED; REVOKED vinh vien; het han **khong co tren chuoi** |
| [SVG](svg/40-lifecycle-root.svg) &middot; [mmd](mmd/40-lifecycle-root.mmd) | mot goc Merkle trong `AnchorRegistry`: chua neo -> ANCHORED -> REVOKED (doc lap voi bitstring) |
| [SVG](svg/40-lifecycle-role-admin.svg) &middot; [mmd](mmd/40-lifecycle-role-admin.mmd) | `RoleRecord` cua admin: ACTIVE / REVOKED, cap lai tao ban ghi moi version+1 |
| [SVG](svg/40-lifecycle-role-issuer.svg) &middot; [mmd](mmd/40-lifecycle-role-issuer.mmd) | `RoleRecord` cua issuer: ACTIVE / SUSPENDED / REVOKED + het han uy quyen |
| [SVG](svg/40-lifecycle-root-transfer.svg) &middot; [mmd](mmd/40-lifecycle-root-transfer.mmd) | `Authority.pending_root`: chuyen quyen root hai buoc `propose_root` -> `accept_root` |

### Trang xem tong hop

[`index.html`](index.html) - mot tep tu chua: thanh ben theo nhom, nhung SVG inline, zoom
bang cuon chuot, keo de di chuyen, nut Fit / 100% / +/-, o tim ten ham (highlight node trong
so do dang mo) va panel chi tiet khi bam vao mot node (chu ky, goi toi, duoc goi boi, ma loi).
Mo bang `file://` cung chay - no doc `inventory.json` kem san trong tep.

Panel chi tiet la MOT COT THAT ben phai, khong phai lop noi de len so do. Nut **Chi tiet** tren
thanh cong cu dong/mo cot do; `fit()` chay SAU khi cot mo/dong nen ti le luon tinh tren be
rong THAT cua khung xem. Bang va o trong panel tu xuong dong, khong cat chu.

## 3. Luong nghiep vu

Tu dau den cuoi, theo thu tu goi trong thuc te (moi buoc ghi ham entry va ma loi chinh):

1. **Dang ky DID** - moi nguoi dung tu ky `did_registry::register_did`; chuoi DID bat buoc ket thuc
   bang dia chi nguoi ky; dia chi co DID da bi thu hoi thi khong dang ky lai duoc (2013).
2. **Root cap admin** - `authority::grant_admin` (chi root; dich phai co DID ACTIVE). Root doi nguoi
   bang `propose_root` -> `accept_root` (hai buoc, nguoi nhan tu ky).
3. **Phe duyet issuer** - `authority::approve_issuer` do root, admin, hoac issuer cha co bit uy quyen 32
   (sub-issuer). Issuer duoc cap mot mask cac bit loai van bang va mot han (0 = khong han).
4. **Issuer neo lo** - `vc_anchor::anchor_batch(root, vc_type, indices)`: lo 1..256 van bang, goc Merkle
   tinh NGOAI chuoi. Chuoi chi luu goc, issuer, loai, so luong va cac chi so trong `status_list` cua
   issuer; **khong co holder, CID hay hash tung VC**. Holder nhan bang chung Merkle + chi so ngoai chuoi.
5. **Doi trang thai theo chi so** - `status_list::suspend` / `revoke` (issuer, admin/root, hoac issuer
   cha), `reinstate` (CHI admin/root). Chi so khong chuyen duoc bi bo qua, khong abort ca lo.
6. **Cap lai** - `vc_anchor::reissue`: trong MOT giao dich thu hoi chi so cu (ly do `replaced`) va neo goc
   moi cho DUNG mot chi so moi. Chuoi khong luu lien ket cu -> moi (chi co `VCReissuedEvent`).
7. **Admin thu hoi ca lo** - `vc_anchor::admin_revoke_root` (vd. issuer gian lan). Khong dung toi bitstring.
8. **Xac minh (ngoai chuoi)** - nguoi xac minh nhan tu holder bang chung Merkle + chi so, roi doi chieu
   `get_root` (goc ton tai, chua thu hoi) va `get_status` / `get_status_list` (bitstring), cung trang thai issuer.

Ai duoc lam gi, DUNG theo rao trong ma (admin = admin ACTIVE co DID ACTIVE; root khong can DID):

| Hanh dong | Ai goi duoc | Dieu kien bat buoc (ma loi) |
|---|---|---|
| `did_registry::register_did` | bat ky dia chi, chi cho CHINH MINH | chuoi DID ket thuc bang dia chi nguoi ky (2011); CID hop le (2008); hash 32 byte (4001); chua tung co DID bi thu hoi (2013) va khong co DID con song (2007) |
| `update_did_document`, `suspend_own_did`, `reactivate_own_did` | chu DID | DID ACTIVE (2003) cho update / suspend; reactivate chi khi chinh chu da khoa (2010) |
| `authority::grant_admin` | root | dich co DID ACTIVE (2006 / 2003); dich khong phai root va khong giu vai tro issuer con song (1016); dich chua la admin con song (1003) |
| `authority::revoke_admin` | root | dich la admin, da tung duoc cap (1002); ban ghi hien hanh chua REVOKED (1009) |
| `propose_root`, `cancel_root_transfer` | root | ung vien khac 0x0 va khac root (1021), khong giu vai tro con song (1016); huy thi phai co de cu (1014) |
| `accept_root` | dia chi dang duoc de cu, TU KY | co de cu dang cho (1014); nguoi ky == pending_root (1015); nguoi ky khong giu vai tro con song (1016) |
| `approve_issuer` | root (moi mask); admin (tru bit uy quyen 32); issuer co bit 32 (mask con, han khong qua han cha) | mask hop le (1020); expires_at == 0 hoac trong tuong lai (1012); nguoi cap hop le (1011 / 2006 / 2003 / 1005 / 1006 / 1012 / 1019 / 1017 / 1013, xem `approver_parent_role`); bit 32 chi root cap (1001); co uy quyen thi bat buoc CID + hash 32 byte (2008 / 4001); DID dich ACTIVE (2006 / 2003); dich khong giu vai tro khac (1016); dich chua la issuer con song (1004); cap qua uy quyen chi cho dia chi CHUA TUNG la issuer (1011) |
| `suspend_issuer`, `revoke_issuer` | admin ACTIVE hoac root; issuer cha hien hanh cua sub-issuer | ban ghi issuer ton tai (1005), chua REVOKED (1008); suspend can dang ACTIVE (1006) |
| `reactivate_issuer` | CHI admin ACTIVE hoac root | ban ghi dang SUSPENDED (1007) |
| `admin_suspend_did`, `admin_reactivate_did`, `admin_revoke_did` | root; admin ACTIVE | nguoi goi la root hoac admin ACTIVE co DID ACTIVE (2003 / 1010); dich khong phai root (1018); dich la admin con song thi CHI root (1018); dich co DID (2006) va chua REVOKED (2005); suspend can DID ACTIVE (2003; hoac tiep quan khoa cua chu); reactivate can DID SUSPENDED (2004) va khong do chinh chu khoa (2012) |
| `vc_anchor::anchor_batch` | issuer ACTIVE (DID ACTIVE, chua het han, cha con hop le) | root 32 byte (4001); vc_type dung mot bit (1020) va nam trong mask (1013); lo 1..256 chi so tang nghiem ngat (3011); root chua neo (3017); moi chi so chua cap va chua vuot 131072 (3021 / 3020) |
| `vc_anchor::reissue` | issuer ACTIVE nhu tren; chi so cu la cua CHINH MINH hoac cua sub-issuer cua minh | root 32 byte (4001); vc_type dung mot bit (1020) va nam trong mask (1013); root chua neo (3017); sai quyen voi chi so cu (3025); chi so cu da cap (3026), chua thu hoi (3004), khong tam ngung (3027); chi so moi chua cap va chua vuot 131072 (3021 / 3020); admin KHONG dung duoc duong nay |
| `status_list::revoke`, `suspend` | issuer tu xu ly danh sach cua minh (het han van duoc); admin ACTIVE hoac root; issuer cha hien hanh | lo hop le (3011); ly do toi da 64 byte (3024); danh sach ton tai (3022); dung quyen (3025); issuer tu xu ly va issuer cha phai con ACTIVE (1006) |
| `status_list::reinstate` | CHI admin ACTIVE hoac root | lo hop le (3011); ly do (3024); danh sach ton tai (3022); nguoi goi la root hoac admin ACTIVE co DID ACTIVE (2003 / 1010); chi so da thu hoi thi bi bo qua |
| `vc_anchor::admin_revoke_root` | admin ACTIVE hoac root | nguoi goi la root hoac admin ACTIVE co DID ACTIVE (2003 / 1010); ly do toi da 64 byte (3024); goc ton tai (3018) va chua thu hoi (3019) |

Quyet dinh #12 (thu hoi luon de hon cap): `anchor_batch` / `reissue` dung `assert_is_active_issuer`
(xet het han, cha con hop le); `revoke` / `suspend` cua issuer tu xu ly chi dung
`assert_can_manage_own_vcs` (DID ACTIVE + ban ghi ACTIVE, **khong** xet het han).

## 4. Bang tra cuu ham

`G` = goi toi (trong goi), `DGB` = duoc goi boi (trong goi). Loi goi framework
(`std::*`, `aptos_std::*`, `aptos_framework::*`) nam o cot rieng.

### `vnu::authority`

> Bat bien: (1) moi dia chi giu TOI DA MOT vai tro; (2) moi vai tro tru root chi dung duoc khi DID ACTIVE; (3) sub-issuer chi hop le khi BAN GHI issuer cha van hop le; (4) thu hoi DID thu hoi luon vai tro; (5) moi lan cap lai tao ban ghi moi.

| Ham | Visibility | Tham so | Tra ve | acquires | G | DGB | Ma loi | Event |
|---|---|---|---|---|---|---|---|---|
| `accept_root` | public entry | new_root: &signer | - | Authority | `authority::holds_live_role` | - | 1014, 1015, 1016 | `RootTransferredEvent` |
| `admin_reactivate_did` | public entry | admin: &signer, target_owner: address, reason: vector&lt;u8&gt; | - | Authority | `authority::assert_can_moderate_did`, `did_registry::admin_reactivate_did` | - | 2003, 1010, 1018, 2006, 2012, 2005, 2004 | `DIDStatusChangedEvent` |
| `admin_revoke_did` | public entry | admin: &signer, target_owner: address, reason: vector&lt;u8&gt; | - | Authority | `authority::assert_can_moderate_did`, `authority::current_mut`, `authority::is_live`, `authority::revoke_admin_record`, `authority::set_issuer_record_status`, `did_registry::admin_revoke_did` | - | 2003, 1010, 1018, 2006, 2005 | `DIDStatusChangedEvent`, `AdminRevokedEvent`, `IssuerStatusChangedEvent` |
| `admin_suspend_did` | public entry | admin: &signer, target_owner: address, reason: vector&lt;u8&gt; | - | Authority | `authority::assert_can_moderate_did`, `did_registry::admin_suspend_did` | - | 2003, 1010, 1018, 2006, 2005 | `DIDStatusChangedEvent` |
| `approve_issuer` | public entry | approver: &signer, issuer: address, vc_type_mask: u64, delegation_vc_cid: vector&lt;u8&gt;, delegation_vc_hash: vector&lt;u8&gt;, expires_at: u64 | - | Authority, DelegationRegistry | `authority::add_record`, `authority::approver_parent_role`, `authority::assert_delegation_proof`, `authority::is_live`, `authority::new_role_record`, `authority::next_version`, `authority::set_parent`, `constants::VC_TYPE_DELEGATION`, `constants::is_valid_mask`, `did_registry::assert_owner_active` | - | 1020, 1012, 1011, 1017, 2003, 1005, 1006, 1019, 1013, 1001, 2008, 4001, 2006, 1016, 1004 | `IssuerApprovedEvent` |
| `cancel_root_transfer` | public entry | root: &signer | - | Authority | `authority::assert_root` | - | 1001, 1014 | `RootTransferCancelledEvent` |
| `grant_admin` | public entry | root: &signer, admin: address | - | Authority | `authority::add_record`, `authority::assert_root`, `authority::is_live`, `authority::new_role_record`, `authority::next_version`, `did_registry::assert_owner_active` | - | 1001, 2006, 2003, 1016, 1003 | `AdminGrantedEvent` |
| `init_delegation_registry` | public entry | publisher: &signer | - | - | - | - | 1011, 4006 | - |
| `propose_root` | public entry | root: &signer, new_root: address | - | Authority | `authority::assert_root`, `authority::holds_live_role` | - | 1001, 1021, 1016 | `RootTransferProposedEvent` |
| `reactivate_issuer` | public entry | admin: &signer, issuer: address, reason: vector&lt;u8&gt; | - | Authority, DelegationRegistry | `authority::set_issuer_status` | - | 2003, 1010, 1005, 1008, 1007 | `IssuerStatusChangedEvent` |
| `revoke_admin` | public entry | root: &signer, admin: address, reason: vector&lt;u8&gt; | - | Authority | `authority::assert_root`, `authority::current_mut`, `authority::revoke_admin_record` | - | 1001, 1002, 1009 | `AdminRevokedEvent` |
| `revoke_issuer` | public entry | caller: &signer, issuer: address, reason: vector&lt;u8&gt; | - | Authority, DelegationRegistry | `authority::set_issuer_status` | - | 2003, 1010, 1005, 1008 | `IssuerStatusChangedEvent` |
| `suspend_issuer` | public entry | caller: &signer, issuer: address, reason: vector&lt;u8&gt; | - | Authority, DelegationRegistry | `authority::set_issuer_status` | - | 2003, 1010, 1005, 1008, 1006 | `IssuerStatusChangedEvent` |
| `assert_can_manage_own_vcs` | public(friend) | issuer: address | - | Authority | `authority::current`, `did_registry::assert_owner_active` | `status_list::assert_can_change` | 2006, 2003, 1006 | - |
| `assert_is_active_admin` | public(friend) | admin: address | - | Authority | `authority::admin_error` | `status_list::assert_can_change`, `vc_anchor::admin_revoke_root` | 2003, 1010 | - |
| `assert_is_active_issuer` | public(friend) | issuer: address, vc_type: u64 | - | Authority, DelegationRegistry | `authority::current`, `authority::issuer_error` | `vc_anchor::anchor_batch`, `vc_anchor::reissue` | 2003, 1005, 1006, 1012, 1019, 1013 | - |
| `is_current_parent` | public(friend) | parent: address, sub: address | bool | Authority, DelegationRegistry | `authority::parent_role_of` | `status_list::assert_can_change`, `vc_anchor::reissue` | - | - |
| `can_delegate` | public (#[view]) | addr: address | bool | Authority, DelegationRegistry | `authority::admin_error`, `authority::delegator_error` | - | - | - |
| `get_admins` | public (#[view]) | - | vector&lt;address&gt; | Authority | - | - | 4005 | - |
| `get_delegator` | public (#[view]) | issuer: address | address | Authority, DelegationRegistry | `authority::parent_role_of` | - | - | - |
| `get_info` | public (#[view]) | addr: address | address, u64, vector&lt;u8&gt;, vector&lt;u8&gt;, u64, u8 | Authority | `authority::get_role` | - | 2006 | - |
| `get_issuers` | public (#[view]) | - | vector&lt;address&gt; | Authority | - | - | 4005 | - |
| `get_pending_root` | public (#[view]) | - | address | Authority | - | - | - | - |
| `get_role` | public (#[view]) | addr: address | RoleRecord | Authority | `authority::current`, `authority::is_live` | `authority::get_info` | 2006 | - |
| `get_roles_paginated` | public (#[view]) | start: u64, limit: u64 | vector&lt;RoleRecord&gt; | Authority | - | - | 4004 | - |
| `get_root_admin` | public (#[view]) | - | address | Authority | - | - | - | - |
| `is_active_admin` | public (#[view]) | addr: address | bool | Authority | `authority::admin_error` | `status_list::assert_can_change` | - | - |
| `is_active_issuer` | public (#[view]) | issuer: address | bool | Authority, DelegationRegistry | `authority::issuer_error` | - | - | - |
| `stats` | public (#[view]) | - | u64, u64 | Authority | - | - | - | - |
| `total_roles` | public (#[view]) | - | u64 | Authority | - | - | - | - |
| `add_record` | private | roles: &mut SmartTable&lt;u64, RoleRecord&gt;, next_id: &mut u64, index: &mut SmartTable&lt;address, u64&gt;, addr: address, record: RoleRecord | - | - | - | `authority::approve_issuer`, `authority::grant_admin` | - | - |
| `admin_error` | private | a: &Authority, addr: address | u64 | - | `authority::current`, `did_registry::has_active_did` | `authority::assert_can_moderate_did`, `authority::assert_is_active_admin`, `authority::can_delegate`, `authority::is_active_admin`, `authority::set_issuer_status` | - | - |
| `approver_parent_role` | private | a: &Authority, approver: address, mask: u64, expires_at: u64, now: u64 | Option&lt;u64&gt; | DelegationRegistry | `authority::current`, `authority::delegator_error`, `authority::is_live`, `did_registry::assert_owner_active` | `authority::approve_issuer` | 1011, 2003, 2006, 1005, 1006, 1019, 1017, 1013, 1012 | - |
| `assert_can_moderate_did` | private | caller: address, target: address | - | Authority | `authority::admin_error`, `authority::is_live` | `authority::admin_reactivate_did`, `authority::admin_revoke_did`, `authority::admin_suspend_did` | 2003, 1010, 1018 | - |
| `assert_delegation_proof` | private | required: bool, cid: &vector&lt;u8&gt;, hash: &vector&lt;u8&gt; | - | - | `did_registry::assert_valid_cid` | `authority::approve_issuer` | 2008, 4001 | - |
| `assert_root` | private | a: &Authority, addr: address | - | - | - | `authority::cancel_root_transfer`, `authority::grant_admin`, `authority::propose_root`, `authority::revoke_admin` | 1001 | - |
| `current` | private | index: &SmartTable&lt;address, u64&gt;, roles: &SmartTable&lt;u64, RoleRecord&gt;, addr: address | &RoleRecord | - | - | `authority::admin_error`, `authority::approver_parent_role`, `authority::assert_can_manage_own_vcs`, `authority::assert_is_active_issuer`, `authority::delegator_error`, `authority::get_role`, `authority::is_live`, `authority::next_version`, `authority::own_issuer_error` | - | - |
| `current_mut` | private | index: &SmartTable&lt;address, u64&gt;, roles: &mut SmartTable&lt;u64, RoleRecord&gt;, addr: address | &mut RoleRecord | - | - | `authority::admin_revoke_did`, `authority::revoke_admin`, `authority::set_issuer_status` | - | - |
| `delegator_error` | private | a: &Authority, addr: address, now: u64 | u64 | DelegationRegistry | `authority::current`, `authority::issuer_error`, `constants::VC_TYPE_DELEGATION` | `authority::approver_parent_role`, `authority::can_delegate` | - | - |
| `holds_live_role` | private | a: &Authority, addr: address | bool | - | `authority::is_live` | `authority::accept_root`, `authority::propose_root` | - | - |
| `init_authority` | private | publisher: &signer, configured_root: address | - | - | - | `authority::init_module` | - | - |
| `init_module` | private | publisher: &signer | - | - | `authority::init_authority` | - | - | - |
| `is_delegator_of` | private | a: &Authority, caller: address, issuer: address, now: u64 | bool | DelegationRegistry | `authority::parent_error`, `authority::parent_role_of` | `authority::set_issuer_status` | - | - |
| `is_live` | private | index: &SmartTable&lt;address, u64&gt;, roles: &SmartTable&lt;u64, RoleRecord&gt;, addr: address | bool | - | `authority::current` | `authority::admin_revoke_did`, `authority::approve_issuer`, `authority::approver_parent_role`, `authority::assert_can_moderate_did`, `authority::get_role`, `authority::grant_admin`, `authority::holds_live_role` | - | - |
| `issuer_error` | private | a: &Authority, addr: address, now: u64 | u64 | DelegationRegistry | `authority::own_issuer_error`, `authority::parent_error`, `authority::parent_role_of` | `authority::assert_is_active_issuer`, `authority::delegator_error`, `authority::is_active_issuer` | - | - |
| `new_role_record` | private | owner: address, version: u64, approved_by: address, now: u64, vc_type_mask: u64, delegation_vc_cid: vector&lt;u8&gt;, delegation_vc_hash: vector&lt;u8&gt;, expires_at: u64 | RoleRecord | - | - | `authority::approve_issuer`, `authority::grant_admin` | - | - |
| `next_version` | private | index: &SmartTable&lt;address, u64&gt;, roles: &SmartTable&lt;u64, RoleRecord&gt;, addr: address | u64 | - | `authority::current` | `authority::approve_issuer`, `authority::grant_admin` | - | - |
| `own_issuer_error` | private | a: &Authority, addr: address, now: u64 | u64 | - | `authority::current`, `did_registry::has_active_did` | `authority::issuer_error`, `authority::parent_error` | - | - |
| `parent_error` | private | a: &Authority, parent_role_id: u64, now: u64 | u64 | - | `authority::own_issuer_error` | `authority::is_delegator_of`, `authority::issuer_error` | - | - |
| `parent_role_of` | private | issuer: address | Option&lt;u64&gt; | DelegationRegistry | - | `authority::get_delegator`, `authority::is_current_parent`, `authority::is_delegator_of`, `authority::issuer_error` | - | - |
| `revoke_admin_record` | private | record: &mut RoleRecord, by: address, reason: vector&lt;u8&gt; | - | - | `authority::set_role_status` | `authority::admin_revoke_did`, `authority::revoke_admin` | - | `AdminRevokedEvent` |
| `set_issuer_record_status` | private | record: &mut RoleRecord, by: address, new_status: u8, reason: vector&lt;u8&gt; | - | - | `authority::set_role_status` | `authority::admin_revoke_did`, `authority::set_issuer_status` | - | `IssuerStatusChangedEvent` |
| `set_issuer_status` | private | caller: &signer, issuer: address, new_status: u8, reason: vector&lt;u8&gt; | - | Authority, DelegationRegistry | `authority::admin_error`, `authority::current_mut`, `authority::is_delegator_of`, `authority::set_issuer_record_status` | `authority::reactivate_issuer`, `authority::revoke_issuer`, `authority::suspend_issuer` | 2003, 1010, 1005, 1008, 1006, 1007 | `IssuerStatusChangedEvent` |
| `set_parent` | private | issuer: address, parent: Option&lt;u64&gt; | - | DelegationRegistry | - | `authority::approve_issuer` | - | - |
| `set_role_status` | private | record: &mut RoleRecord, status: u8, reason: vector&lt;u8&gt; | - | - | - | `authority::revoke_admin_record`, `authority::set_issuer_record_status` | - | - |

<details><summary>Loi goi framework cua module <code>authority</code></summary>

| Ham | Goi framework |
|---|---|
| `accept_root` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `std::signer::address_of` |
| `add_record` | `aptos_std::smart_table::add`, `aptos_std::smart_table::upsert` |
| `admin_error` | `aptos_std::smart_table::contains` |
| `admin_reactivate_did` | `std::signer::address_of` |
| `admin_revoke_did` | `std::signer::address_of` |
| `admin_suspend_did` | `std::signer::address_of` |
| `approve_issuer` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `std::option::is_some`, `std::signer::address_of` |
| `approver_parent_role` | `aptos_std::smart_table::borrow`, `std::option::none`, `std::option::some` |
| `assert_delegation_proof` | `std::vector::is_empty`, `std::vector::length` |
| `assert_is_active_issuer` | `aptos_framework::timestamp::now_seconds` |
| `can_delegate` | `aptos_framework::timestamp::now_seconds` |
| `cancel_root_transfer` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `std::signer::address_of` |
| `current` | `aptos_std::smart_table::borrow` |
| `current_mut` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::borrow_mut` |
| `delegator_error` | `aptos_std::smart_table::contains` |
| `get_admins` | `aptos_std::smart_table::keys`, `aptos_std::smart_table::length` |
| `get_delegator` | `aptos_std::smart_table::borrow`, `std::option::is_none` |
| `get_issuers` | `aptos_std::smart_table::keys`, `aptos_std::smart_table::length` |
| `get_role` | `aptos_std::smart_table::contains` |
| `get_roles_paginated` | `aptos_std::smart_table::borrow`, `std::vector::empty`, `std::vector::length`, `std::vector::push_back` |
| `grant_admin` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `std::signer::address_of` |
| `init_authority` | `aptos_std::smart_table::new`, `std::move_to`, `std::signer::address_of` |
| `init_delegation_registry` | `aptos_std::smart_table::new`, `std::move_to`, `std::signer::address_of` |
| `is_active_issuer` | `aptos_framework::timestamp::now_seconds` |
| `is_current_parent` | `aptos_std::smart_table::borrow`, `std::option::borrow`, `std::option::is_none` |
| `is_delegator_of` | `aptos_std::smart_table::borrow`, `std::option::borrow`, `std::option::is_some` |
| `is_live` | `aptos_std::smart_table::contains` |
| `issuer_error` | `std::option::borrow`, `std::option::is_some` |
| `next_version` | `aptos_std::smart_table::contains` |
| `own_issuer_error` | `aptos_std::smart_table::contains` |
| `parent_error` | `aptos_std::smart_table::borrow` |
| `parent_role_of` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains`, `std::option::none`, `std::option::some` |
| `propose_root` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `std::signer::address_of` |
| `reactivate_issuer` | `std::signer::address_of` |
| `revoke_admin` | `aptos_std::smart_table::contains`, `std::signer::address_of` |
| `revoke_admin_record` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds` |
| `revoke_issuer` | `std::signer::address_of` |
| `set_issuer_record_status` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds` |
| `set_issuer_status` | `aptos_framework::timestamp::now_seconds`, `aptos_std::smart_table::contains`, `std::signer::address_of` |
| `set_parent` | `aptos_std::smart_table::contains`, `aptos_std::smart_table::remove`, `aptos_std::smart_table::upsert`, `std::option::destroy_some`, `std::option::is_some` |
| `set_role_status` | `aptos_framework::timestamp::now_seconds` |
| `suspend_issuer` | `std::signer::address_of` |

</details>

### `vnu::did_registry`

> Vong doi DID. Ai duoc goi cac ham admin_* va bao ve root/admin la viec cua vnu::authority.

| Ham | Visibility | Tham so | Tra ve | acquires | G | DGB | Ma loi | Event |
|---|---|---|---|---|---|---|---|---|
| `reactivate_own_did` | public entry | owner: &signer | - | DIDRegistry | `constants::REASON_TYPE_OTHER`, `did_registry::record_of`, `did_registry::set_status` | - | 2006, 2004, 2010, 2005 | `DIDStatusChangedEvent` |
| `register_did` | public entry | owner: &signer, did_string: vector&lt;u8&gt;, document_cid: vector&lt;u8&gt;, document_hash: vector&lt;u8&gt; | - | DIDRegistry | `did_registry::assert_valid_cid`, `did_registry::assert_valid_did_string`, `did_registry::record_of` | - | 2011, 2008, 4001, 2013, 2007, 2001 | `DIDRegisteredEvent` |
| `suspend_own_did` | public entry | owner: &signer | - | DIDRegistry | `constants::REASON_TYPE_OTHER`, `did_registry::set_status` | - | 2006, 2005, 2003 | `DIDStatusChangedEvent` |
| `update_did_document` | public entry | owner: &signer, new_document_cid: vector&lt;u8&gt;, new_document_hash: vector&lt;u8&gt;, expected_version: u64 | - | DIDRegistry | `did_registry::assert_valid_cid`, `did_registry::record_of_mut` | - | 2008, 4001, 2006, 2003, 2009 | `DIDDocumentUpdatedEvent` |
| `admin_reactivate_did` | public(friend) | admin_addr: address, target_owner: address, reason: vector&lt;u8&gt; | - | DIDRegistry | `did_registry::record_of`, `did_registry::set_status` | `authority::admin_reactivate_did` | 2006, 2012, 2005, 2004 | `DIDStatusChangedEvent` |
| `admin_revoke_did` | public(friend) | admin_addr: address, target_owner: address, reason: vector&lt;u8&gt; | - | DIDRegistry | `did_registry::set_status` | `authority::admin_revoke_did` | 2006, 2005 | `DIDStatusChangedEvent` |
| `admin_suspend_did` | public(friend) | admin_addr: address, target_owner: address, reason: vector&lt;u8&gt; | - | DIDRegistry | `did_registry::set_status` | `authority::admin_suspend_did` | 2006, 2005, 2003 | `DIDStatusChangedEvent` |
| `assert_owner_active` | public(friend) | owner: address | - | DIDRegistry | `did_registry::record_of` | `authority::approve_issuer`, `authority::approver_parent_role`, `authority::assert_can_manage_own_vcs`, `authority::grant_admin` | 2006, 2003 | - |
| `assert_valid_cid` | public(friend) | cid: &vector&lt;u8&gt; | - | - | - | `authority::assert_delegation_proof`, `did_registry::register_did`, `did_registry::update_did_document` | 2008 | - |
| `get_did` | public (#[view]) | did_string: vector&lt;u8&gt; | DIDRecord | DIDRegistry | - | `did_registry::resolve_did` | 2002 | - |
| `get_did_by_owner` | public (#[view]) | owner: address | DIDRecord | DIDRegistry | `did_registry::record_of` | `did_registry::resolve_did_by_owner` | 2006 | - |
| `get_dids` | public (#[view]) | - | vector&lt;vector&lt;u8&gt;&gt; | DIDRegistry | - | - | 4005 | - |
| `get_dids_paginated` | public (#[view]) | start: u64, limit: u64 | vector&lt;DIDRecord&gt; | DIDRegistry | - | - | 4004 | - |
| `get_owners` | public (#[view]) | - | vector&lt;address&gt; | DIDRegistry | - | - | 4005 | - |
| `has_active_did` | public (#[view]) | owner: address | bool | DIDRegistry | `did_registry::record_of` | `authority::admin_error`, `authority::own_issuer_error` | - | - |
| `resolve_did` | public (#[view]) | did_string: vector&lt;u8&gt; | vector&lt;u8&gt;, vector&lt;u8&gt;, vector&lt;u8&gt;, u8, u64 | DIDRegistry | `did_registry::get_did` | - | 2002 | - |
| `resolve_did_by_owner` | public (#[view]) | owner: address | vector&lt;u8&gt;, vector&lt;u8&gt;, vector&lt;u8&gt;, u8, u64 | DIDRegistry | `did_registry::get_did_by_owner` | - | 2006 | - |
| `total_dids` | public (#[view]) | - | u64 | DIDRegistry | - | - | - | - |
| `address_hex` | private | addr: address | vector&lt;u8&gt; | - | - | `did_registry::assert_valid_did_string` | - | - |
| `assert_valid_did_string` | private | did: &vector&lt;u8&gt;, owner: address | - | - | `did_registry::address_hex` | `did_registry::register_did` | 2011 | - |
| `init_module` | private | publisher: &signer | - | - | - | - | - | - |
| `record_of` | private | reg: &DIDRegistry, owner: address | &DIDRecord | - | - | `did_registry::admin_reactivate_did`, `did_registry::assert_owner_active`, `did_registry::get_did_by_owner`, `did_registry::has_active_did`, `did_registry::reactivate_own_did`, `did_registry::register_did` | 2006 | - |
| `record_of_mut` | private | reg: &mut DIDRegistry, owner: address | &mut DIDRecord | - | - | `did_registry::set_status`, `did_registry::update_did_document` | 2006 | - |
| `set_status` | private | target_owner: address, new_status: u8, changed_by: address, reason: vector&lt;u8&gt; | - | DIDRegistry | `did_registry::record_of_mut` | `did_registry::admin_reactivate_did`, `did_registry::admin_revoke_did`, `did_registry::admin_suspend_did`, `did_registry::reactivate_own_did`, `did_registry::suspend_own_did` | 2006, 2005, 2003, 2004 | `DIDStatusChangedEvent` |

<details><summary>Loi goi framework cua module <code>did_registry</code></summary>

| Ham | Goi framework |
|---|---|
| `address_hex` | `std::bcs::to_bytes`, `std::vector::borrow`, `std::vector::length`, `std::vector::push_back` |
| `assert_valid_cid` | `std::vector::length` |
| `assert_valid_did_string` | `std::vector::borrow`, `std::vector::length` |
| `get_did` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains` |
| `get_dids` | `aptos_std::smart_table::keys`, `aptos_std::smart_table::length` |
| `get_dids_paginated` | `aptos_std::smart_table::borrow`, `std::vector::empty`, `std::vector::length`, `std::vector::push_back` |
| `get_owners` | `aptos_std::smart_table::keys`, `aptos_std::smart_table::length` |
| `has_active_did` | `aptos_std::smart_table::contains` |
| `init_module` | `aptos_std::smart_table::new`, `std::move_to` |
| `reactivate_own_did` | `std::signer::address_of` |
| `record_of` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains` |
| `record_of_mut` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::borrow_mut`, `aptos_std::smart_table::contains` |
| `register_did` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `aptos_std::smart_table::add`, `aptos_std::smart_table::contains`, `aptos_std::smart_table::upsert`, `std::signer::address_of` |
| `set_status` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds` |
| `suspend_own_did` | `std::signer::address_of` |
| `update_did_document` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `std::signer::address_of` |

</details>

### `vnu::vc_anchor`

> Neo van bang theo lo (goc Merkle), thay vc_registry cua goi v1. Tren chuoi chi co goc, issuer, loai, so luong va cac chi so trong status_list - khong co holder, CID hay hash tung VC. Trang thai tung VC nam o vnu::status_list; admin thu hoi ca lo bang admin_revoke_root.

| Ham | Visibility | Tham so | Tra ve | acquires | G | DGB | Ma loi | Event |
|---|---|---|---|---|---|---|---|---|
| `admin_revoke_root` | public entry | caller: &signer, root: vector&lt;u8&gt;, reason: vector&lt;u8&gt; | - | AnchorRegistry | `authority::assert_is_active_admin`, `status_list::assert_reason` | - | 2003, 1010, 3024, 3018, 3019 | `RootRevokedEvent` |
| `anchor_batch` | public entry | issuer: &signer, root: vector&lt;u8&gt;, vc_type: u64, indices: vector&lt;u64&gt; | - | AnchorRegistry | `authority::assert_is_active_issuer`, `constants::is_single_vc_type`, `status_list::assert_batch`, `status_list::mark_used` | - | 4001, 1020, 3011, 3017, 2003, 1005, 1006, 1012, 1019, 1013, 3020, 3021 | `VCBatchAnchoredEvent` |
| `reissue` | public entry | issuer: &signer, root: vector&lt;u8&gt;, vc_type: u64, new_index: u64, old_issuer: address, old_index: u64 | - | AnchorRegistry | `authority::assert_is_active_issuer`, `authority::is_current_parent`, `constants::is_single_vc_type`, `status_list::mark_used`, `status_list::revoke_for_reissue` | - | 4001, 1020, 3017, 2003, 1005, 1006, 1012, 1019, 1013, 3025, 3026, 3004, 3027, 3020, 3021 | `VCBatchAnchoredEvent`, `VCReissuedEvent` |
| `get_root` | public (#[view]) | root: vector&lt;u8&gt; | bool, address, u64, u64, u64, bool, u64 | AnchorRegistry | - | - | - | - |
| `is_index_used` | public (#[view]) | issuer: address, index: u64 | bool | - | `status_list::is_used` | - | - | - |
| `root_count` | public (#[view]) | - | u64 | AnchorRegistry | - | - | - | - |
| `init_module` | private | publisher: &signer | - | - | - | - | - | - |

<details><summary>Loi goi framework cua module <code>vc_anchor</code></summary>

| Ham | Goi framework |
|---|---|
| `admin_revoke_root` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `aptos_std::smart_table::borrow_mut`, `aptos_std::smart_table::contains`, `std::signer::address_of` |
| `anchor_batch` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `aptos_std::smart_table::add`, `aptos_std::smart_table::contains`, `std::signer::address_of`, `std::vector::length` |
| `get_root` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains` |
| `init_module` | `aptos_std::smart_table::new`, `std::move_to` |
| `reissue` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `aptos_std::smart_table::add`, `aptos_std::smart_table::contains`, `std::signer::address_of`, `std::vector::length` |

</details>

### `vnu::status_list`

> Danh sach trang thai VC kieu W3C Bitstring Status List, moi issuer mot danh sach 3 bitstring (used / revoked / suspended). Chi so khong truy ra nguoi giu VC. Thu hoi luon de hon cap (quyet dinh #12, M-06): revoke/suspend can issuer tu xu ly, admin/root hoac issuer cha hien hanh; reinstate chi admin/root. Muc khong chuyen duoc thi bi bo qua, khong abort ca lo.

| Ham | Visibility | Tham so | Tra ve | acquires | G | DGB | Ma loi | Event |
|---|---|---|---|---|---|---|---|---|
| `reinstate` | public entry | caller: &signer, issuer: address, indices: vector&lt;u64&gt;, reason: vector&lt;u8&gt; | - | StatusRegistry | `status_list::change` | - | 3011, 3024, 3022, 2003, 1010 | `StatusChangedEvent` |
| `revoke` | public entry | caller: &signer, issuer: address, indices: vector&lt;u64&gt;, reason: vector&lt;u8&gt; | - | StatusRegistry | `status_list::change` | - | 3011, 3024, 3022, 3025, 2006, 2003, 1006 | `StatusChangedEvent` |
| `suspend` | public entry | caller: &signer, issuer: address, indices: vector&lt;u64&gt;, reason: vector&lt;u8&gt; | - | StatusRegistry | `status_list::change` | - | 3011, 3024, 3022, 3025, 2006, 2003, 1006 | `StatusChangedEvent` |
| `assert_batch` | public(friend) | indices: &vector&lt;u64&gt; | - | - | - | `status_list::change`, `vc_anchor::anchor_batch` | 3011 | - |
| `assert_reason` | public(friend) | reason: &vector&lt;u8&gt; | - | - | - | `status_list::change`, `vc_anchor::admin_revoke_root` | 3024 | - |
| `mark_used` | public(friend) | issuer: address, indices: &vector&lt;u64&gt; | - | StatusRegistry | `status_list::get_bit`, `status_list::set_bit` | `vc_anchor::anchor_batch`, `vc_anchor::reissue` | 3020, 3021 | - |
| `revoke_for_reissue` | public(friend) | old_issuer: address, old_index: u64, by: address | - | StatusRegistry | `status_list::get_bit`, `status_list::set_bit` | `vc_anchor::reissue` | 3026, 3004, 3027 | `StatusChangedEvent` |
| `get_list_meta` | public (#[view]) | issuer: address | bool, u64, u64, u64, u64, u64 | StatusRegistry | - | - | - | - |
| `get_status` | public (#[view]) | issuer: address, index: u64 | bool, bool, bool | StatusRegistry | `status_list::get_bit` | - | - | - |
| `get_status_list` | public (#[view]) | issuer: address, purpose: u8 | vector&lt;u8&gt; | StatusRegistry | `status_list::zero_chunk` | - | 3023 | - |
| `is_used` | public | issuer: address, index: u64 | bool | StatusRegistry | `status_list::get_bit` | `vc_anchor::is_index_used` | - | - |
| `assert_can_change` | private | caller: address, issuer: address, action: u8 | - | - | `authority::assert_can_manage_own_vcs`, `authority::assert_is_active_admin`, `authority::is_active_admin`, `authority::is_current_parent` | `status_list::change` | 2003, 1010, 2006, 2003, 1006, 3025 | - |
| `bit_mask` | private | index: u64 | u8 | - | - | `status_list::get_bit`, `status_list::set_bit` | - | - |
| `can_apply` | private | list: &IssuerList, action: u8, index: u64 | bool | - | `status_list::get_bit` | `status_list::change` | - | - |
| `change` | private | caller: address, issuer: address, indices: vector&lt;u64&gt;, reason: vector&lt;u8&gt;, action: u8 | - | StatusRegistry | `status_list::assert_batch`, `status_list::assert_can_change`, `status_list::assert_reason`, `status_list::can_apply`, `status_list::set_bit` | `status_list::reinstate`, `status_list::revoke`, `status_list::suspend` | 3011, 3024, 3022, 3025, 2003, 1010, 2006, 2003, 1006 | `StatusChangedEvent` |
| `get_bit` | private | table: &SmartTable&lt;u64, vector&lt;u8&gt;&gt;, index: u64 | bool | - | `status_list::bit_mask` | `status_list::can_apply`, `status_list::get_status`, `status_list::is_used`, `status_list::mark_used`, `status_list::revoke_for_reissue` | - | - |
| `init_module` | private | publisher: &signer | - | - | - | - | - | - |
| `set_bit` | private | table: &mut SmartTable&lt;u64, vector&lt;u8&gt;&gt;, index: u64, on: bool | - | - | `status_list::bit_mask`, `status_list::zero_chunk` | `status_list::change`, `status_list::mark_used`, `status_list::revoke_for_reissue` | - | - |
| `zero_chunk` | private | - | vector&lt;u8&gt; | - | - | `status_list::get_status_list`, `status_list::set_bit` | - | - |

<details><summary>Loi goi framework cua module <code>status_list</code></summary>

| Ham | Goi framework |
|---|---|
| `assert_batch` | `std::vector::borrow`, `std::vector::length` |
| `assert_reason` | `std::vector::length` |
| `change` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `aptos_std::smart_table::borrow_mut`, `aptos_std::smart_table::contains`, `std::vector::borrow`, `std::vector::empty`, `std::vector::length`, `std::vector::push_back` |
| `get_bit` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains`, `std::vector::borrow` |
| `get_list_meta` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains` |
| `get_status` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains` |
| `get_status_list` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains`, `std::vector::append`, `std::vector::empty` |
| `init_module` | `aptos_std::smart_table::new`, `std::move_to` |
| `is_used` | `aptos_std::smart_table::borrow`, `aptos_std::smart_table::contains` |
| `mark_used` | `aptos_framework::timestamp::now_seconds`, `aptos_std::smart_table::add`, `aptos_std::smart_table::borrow_mut`, `aptos_std::smart_table::contains`, `aptos_std::smart_table::new`, `std::vector::borrow`, `std::vector::length` |
| `reinstate` | `std::signer::address_of` |
| `revoke` | `std::signer::address_of` |
| `revoke_for_reissue` | `aptos_framework::event::emit`, `aptos_framework::timestamp::now_seconds`, `aptos_std::smart_table::borrow_mut`, `aptos_std::smart_table::contains` |
| `set_bit` | `aptos_std::smart_table::add`, `aptos_std::smart_table::borrow_mut`, `aptos_std::smart_table::contains`, `std::vector::borrow_mut` |
| `suspend` | `std::signer::address_of` |
| `zero_chunk` | `std::vector::empty`, `std::vector::push_back` |

</details>

### `vnu::errors`

> Toan bo ma abort cua goi: 51 hang so, 51 accessor public. Giao dien dich ma theo SO (frontend/src/lib/chain.ts) vi vm_status chi kem ma hex, khong kem ten hang so (bai hoc #27).

Module khong co storage, khong goi ham nao khac trong goi.

| Ma | Hang so | Accessor | Nhom | Y nghia (theo ma) |
|---|---|---|---|---|
| 1001 | `E_NOT_ROOT_ADMIN` | `errors::not_root_admin()` | authority |  |
| 1002 | `E_NOT_ADMIN` | `errors::not_admin()` | authority |  |
| 1003 | `E_ADMIN_ALREADY_EXISTS` | `errors::admin_already_exists()` | authority |  |
| 1004 | `E_ISSUER_ALREADY_EXISTS` | `errors::issuer_already_exists()` | authority |  |
| 1005 | `E_ISSUER_NOT_FOUND` | `errors::issuer_not_found()` | authority |  |
| 1006 | `E_ISSUER_NOT_ACTIVE` | `errors::issuer_not_active()` | authority |  |
| 1007 | `E_ISSUER_NOT_SUSPENDED` | `errors::issuer_not_suspended()` | authority |  |
| 1008 | `E_ISSUER_ALREADY_REVOKED` | `errors::issuer_already_revoked()` | authority |  |
| 1009 | `E_ADMIN_ALREADY_REVOKED` | `errors::admin_already_revoked()` | authority |  |
| 1010 | `E_ADMIN_NOT_ACTIVE` | `errors::admin_not_active()` | authority |  |
| 1011 | `E_NOT_AUTHORIZED` | `errors::not_authorized()` | authority |  |
| 1012 | `E_ISSUER_CAP_EXPIRED` | `errors::issuer_cap_expired()` | authority |  |
| 1013 | `E_UNAUTHORIZED_VC_TYPE` | `errors::unauthorized_vc_type()` | authority |  |
| 1014 | `E_NO_PENDING_ROOT` | `errors::no_pending_root()` | authority |  |
| 1015 | `E_NOT_PENDING_ROOT` | `errors::not_pending_root()` | authority |  |
| 1016 | `E_ROLE_CONFLICT` | `errors::role_conflict()` | authority |  |
| 1017 | `E_CANNOT_DELEGATE` | `errors::cannot_delegate()` | authority |  |
| 1018 | `E_PROTECTED_TARGET` | `errors::protected_target()` | authority |  |
| 1019 | `E_DELEGATOR_NOT_ACTIVE` | `errors::delegator_not_active()` | authority |  |
| 1020 | `E_INVALID_VC_TYPE` | `errors::invalid_vc_type()` | authority |  |
| 1021 | `E_INVALID_ROOT_CANDIDATE` | `errors::invalid_root_candidate()` | authority |  |
| 2001 | `E_DID_ALREADY_REGISTERED` | `errors::did_already_registered()` | identity |  |
| 2002 | `E_DID_NOT_FOUND` | `errors::did_not_found()` | identity |  |
| 2003 | `E_DID_NOT_ACTIVE` | `errors::did_not_active()` | identity |  |
| 2004 | `E_DID_NOT_SUSPENDED` | `errors::did_not_suspended()` | identity |  |
| 2005 | `E_DID_ALREADY_REVOKED` | `errors::did_already_revoked()` | identity |  |
| 2006 | `E_OWNER_NOT_EXISTS` | `errors::owner_not_exists()` | identity |  |
| 2007 | `E_OWNER_HAS_DID` | `errors::owner_has_did()` | identity |  |
| 2008 | `E_INVALID_CID` | `errors::invalid_cid()` | identity |  |
| 2009 | `E_STABLE_DID_VERSION` | `errors::stable_did_version()` | identity |  |
| 2010 | `E_NOT_SELF_SUSPENDED` | `errors::not_self_suspended()` | identity |  |
| 2011 | `E_DID_NOT_BOUND_TO_OWNER` | `errors::did_not_bound_to_owner()` | identity |  |
| 2012 | `E_OWNER_LOCKED` | `errors::owner_locked()` | identity |  |
| 2013 | `E_DID_PERMANENTLY_REVOKED` | `errors::did_permanently_revoked()` | identity |  |
| 3004 | `E_VC_ALREADY_REVOKED` | `errors::vc_already_revoked()` | credential |  |
| 3011 | `E_INVALID_BATCH` | `errors::invalid_batch()` | credential | lo rong, qua 256 chi so (MAX_BATCH), hoac chi so khong tang nghiem ngat |
| 3017 | `E_ROOT_EXISTS` | `errors::root_exists()` | credential | goc Merkle da duoc neo |
| 3018 | `E_ROOT_NOT_FOUND` | `errors::root_not_found()` | credential | goc Merkle chua tung duoc neo |
| 3019 | `E_ROOT_ALREADY_REVOKED` | `errors::root_already_revoked()` | credential | goc Merkle da bi thu hoi |
| 3020 | `E_INDEX_OUT_OF_RANGE` | `errors::index_out_of_range()` | credential | chi so &gt;= LIST_SIZE (131072) |
| 3021 | `E_INDEX_USED` | `errors::index_used()` | credential | chi so da cap (ke ca trung trong cung lo) |
| 3022 | `E_LIST_NOT_FOUND` | `errors::list_not_found()` | credential | issuer chua co danh sach trang thai |
| 3023 | `E_INVALID_PURPOSE` | `errors::invalid_purpose()` | credential | purpose ngoai {0, 1, 2} (0 thu hoi, 1 tam ngung, 2 da dung) |
| 3024 | `E_REASON_TOO_LONG` | `errors::reason_too_long()` | credential | ly do dai qua 64 byte (MAX_REASON_BYTES) |
| 3025 | `E_NOT_STATUS_AUTHORITY` | `errors::not_status_authority()` | credential | nguoi goi khong phai issuer cha hien hanh cua issuer dich (va khong phai admin / chinh issuer); hoac reissue: khong phai issuer cu / issuer cha cua issuer cu |
| 3026 | `E_INDEX_NOT_USED` | `errors::index_not_used()` | credential | chi so chua cap cho VC nao (hoac issuer chua co danh sach) |
| 3027 | `E_VC_SUSPENDED` | `errors::vc_suspended()` | credential | reissue: chi so cu dang tam ngung |
| 4001 | `E_HASH_WRONG_LENGTH` | `errors::hash_wrong_length()` | utils |  |
| 4004 | `E_INVALID_PAGE` | `errors::invalid_page()` | utils |  |
| 4005 | `E_RESULT_TOO_LARGE` | `errors::result_too_large()` | utils |  |
| 4006 | `E_ALREADY_INITIALIZED` | `errors::already_initialized()` | utils |  |

### `vnu::constants`

> Toan bo la `public inline fun`: duoc nhung tai cho goi, khong sinh lenh CALL.

Module khong co storage, khong goi ham nao khac trong goi.

| Ham | Tra ve | Gia tri | Ghi chu |
|---|---|---|---|
| `VC_TYPE_DELEGATION()` | `u64` | 32 | inline; bit 32 = quyen cap sub-issuer. Chi root cap duoc bit nay. |
| `ALL_VC_TYPES()` | `u64` | 63 | inline; hop cua moi bit = 63. |
| `REASON_TYPE_OTHER()` | `vector<u8>` | - | inline; b"Other" - ly do mac dinh khi chu tu khoa/mo DID. |
| `is_valid_mask()` | `bool` | - | inline; mask != 0 va khong co bit la. |
| `is_single_vc_type()` | `bool` | - | inline; dung MOT bit da dinh nghia (vc_type & (vc_type-1) == 0). |

## 5. Canh bao

### 5.1 Ham `private` / `public(friend)` khong ai goi (ma chet)

**Khong co.** Moi ham `private` va `public(friend)` deu co it nhat mot noi goi trong goi.

`init_module` cua 4 module nghiep vu khong co noi goi nao trong ma nguon - **dung**:
may ao Move goi no mot lan khi publish. Goi v2 la goi publish moi nen `init_module` tao moi resource
(`init_authority` tao ca `Authority` va `DelegationRegistry`); `init_delegation_registry` la entry
khoi tao rieng con lai, danh cho truong hop nang cap goi cu thieu resource do.

### 5.2 Ham `public` / ma loi co le thua

| Ham / ma | Van de | Danh gia |
|---|---|---|
| `status_list::is_used` | `public` (khong phai `#[view]`), chi `vc_anchor::is_index_used` goi | Co y: view cua `vc_anchor` chuyen tiep sang day |

### 5.3 Entry function khong kiem vai tro (root / admin / issuer); rao la chu ky hoac `signer == @vnu`

| Entry | Danh gia |
|---|---|
| `authority::accept_root` | CO Y VA LA DIEM MAU CHOT. Luc ky nhan, nguoi do CHUA phai root nen khong the kiem vai tro. Rao that la `signer == pending_root`: chinh chu ky la bang chung giu khoa rieng (quyet dinh 11). |
| `authority::init_delegation_registry` | Kiem `signer == @vnu` (tai khoan publish goi), khong kiem root. Dung: resource chi move_to vao @vnu duoc, va chi chay duoc MOT lan. |
| `did_registry::reactivate_own_did` | Co y. Rao la `suspended_by == owner`: DID bi admin khoa thi chi admin mo duoc. |
| `did_registry::register_did` | Co y. Ai cung tu dang ky DID cho CHINH MINH; rao la `assert_valid_did_string` bat chuoi DID phai ket thuc bang dia chi nguoi ky, nen khong chiem truoc DID cua ai duoc. |
| `did_registry::suspend_own_did` | Co y. Tu khoa DID cua chinh minh. |
| `did_registry::update_did_document` | Co y. Dia chi lay tu `signer`, khong nhan tu tham so -> chi sua duoc DID cua chinh minh. Co CAS qua `expected_version`. |

Con lai **17/23** entry function deu co rao quyen tuong minh:
`assert_root` (chi root), `admin_error` / `assert_is_active_admin` (root hoac admin ACTIVE),
`assert_is_active_issuer` (issuer hop le, dung o `anchor_batch` / `reissue`),
`status_list::assert_can_change` (issuer tu xu ly, admin/root, hoac `is_current_parent`),
`is_current_parent` (issuer cha cua sub-issuer, dung o `reissue`).

### 5.4 Nhanh khong con duong cham toi

| Vi tri | Noi dung |
|---|---|
| `did_registry::register_did`, `assert!(!contains(did_string_to_id, did_string))` -> `E_DID_ALREADY_REGISTERED` (2001) | Tu C1, chuoi DID bat buoc ket thuc bang dia chi chu **va** moi dia chi chi dang ky mot lan, nen khong con dau vao nao cham toi duoc rao nay. Giu lai lam lop phong thu thu hai |

### 5.5 Diem khac dang luu y (khong phai loi, nhung de doc sai)

| Diem | Noi dung |
|---|---|
| `authority::current` / `current_mut` | **Abort cua `smart_table`** (khong phai ma loi cua goi, nen giao dien khong dich duoc) neu `index` chua co `addr`. Phan lon noi goi co `smart_table::contains` ngay truoc do, hoac di sau mot rao (`is_live`, `own_issuer_error`, `delegator_error`) da kiem. Ngoai le: `assert_can_manage_own_vcs` goi `current` **khong co** rao trong than ham - an toan nho MOT TIEN DIEU KIEN CUA HAM GOI: `status_list::assert_can_change` chi goi no khi danh sach cua `issuer` da ton tai (E_LIST_NOT_FOUND 3022 - danh sach chi sinh ra khi dia chi da qua `assert_is_active_issuer`) va nguoi goi la chinh issuer do hoac `is_current_parent` da dung; bang `issuers` khong bao gio xoa phan tu. Chu thich trong ma ghi ro dieu nay. **CAN XAC NHAN** neu sau nay co them noi goi thu ba |
| `status_list::change` | Muc khong chuyen duoc (`can_apply` sai) bi dua vao `skipped`, **khong abort ca lo**; `version` va `updated_at` van tang, `StatusChangedEvent` van phat ke ca khi `changed` rong |
| Thu hoi de len tam ngung | `revoke` khong xoa bit `suspended`: muc da thu hoi tu SUSPENDED giu ca hai bit, van doc la thu hoi. `reinstate` bo qua muc da thu hoi |
| `vc_anchor::reissue` | Chuoi **khong luu** lien ket cu -> moi (chi co `VCReissuedEvent`, indexer dung lai). Chi so cu dang tam ngung bi tu choi (3027): phai admin `reinstate` truoc |
| Goc da thu hoi | `admin_revoke_root` KHONG doi bitstring va khong cho neo lai cung goc (3017). Nguoi xac minh phai doi chieu **ca** `get_root` **lan** `get_status` |
| Thu tu bit | Theo W3C Bitstring Status List: chi so 0 la bit **trai nhat** cua byte 0, mat na `128 >> (i % 8)`; 64 khoi x 256 byte moi bitstring |
| `get_roles_paginated`, `get_dids_paginated` | Da co tren chuoi nhung chua noi nao trong goi goi toi. Khi so ban ghi vuot 500 thi cac view liet ke toan bo se abort `E_RESULT_TOO_LARGE` (4005) |
| `authority::parent_role_of` | Khong abort khi `DelegationRegistry` chua ton tai - tra `none`. Nho vay goi chua khoi tao resource do van chay duoc |

## 6. Gioi han cua tai lieu nay

- Pham vi la `sources/*.move`. `tests/` va ham `#[test_only]` **bi loai** theo yeu cau:
  `authority` 17, `did_registry` 10, `vc_anchor` 3, `status_list` 3 ham `#[test_only]` khong nam trong bang nao o day.
- Cot `G` / `DGB` chi tinh **loi goi tinh trong ma nguon**. Ham `inline` cua
  `vnu::constants` duoc nhung tai cho khi bien dich, nen tren bytecode khong co lenh goi
  tuong ung - so do van ve canh de nguoi doc thay quan he logic.
- Loi goi toi `vnu::errors::*` khong ve trong `calls`; quan he voi `errors` / `constants` ve bang canh `use`.
- Thu tu `assert!` trong cac so do luong lay **dung thu tu trong ma nguon**: thu tu nay la
  mot phan cua hop dong API, doi thu tu la doi ma loi tra ve cho cung mot dau vao sai.
  Dan `[:dong]` trong so do la so dong trong `sources/*.move` luc sinh tai lieu.
- Tai lieu **khong** doi chieu voi bytecode da deploy; cong cu doi chieu ABI / mo phong tren
  fullnode nam ngoai bo sinh nay.

