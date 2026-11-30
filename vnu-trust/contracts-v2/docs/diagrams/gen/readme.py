# -*- coding: utf-8 -*-
"""Sinh docs/diagrams/README.md tu inventory.json (goi v2).

Moi con so trong README deu TINH tu inventory.json hoac tu thu muc mmd/ svg/ luc sinh,
khong ghi cung.
"""
import json, os, glob

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(HERE, ".."))

ENTRY_NO_ROLE_CHECK = {
    "did_registry::register_did":
        "Co y. Ai cung tu dang ky DID cho CHINH MINH; rao la `assert_valid_did_string` "
        "bat chuoi DID phai ket thuc bang dia chi nguoi ky, nen khong chiem truoc DID cua ai duoc.",
    "did_registry::update_did_document":
        "Co y. Dia chi lay tu `signer`, khong nhan tu tham so -> chi sua duoc DID cua chinh minh. "
        "Co CAS qua `expected_version`.",
    "did_registry::suspend_own_did": "Co y. Tu khoa DID cua chinh minh.",
    "did_registry::reactivate_own_did":
        "Co y. Rao la `suspended_by == owner`: DID bi admin khoa thi chi admin mo duoc.",
    "authority::accept_root":
        "CO Y VA LA DIEM MAU CHOT. Luc ky nhan, nguoi do CHUA phai root nen khong the kiem vai tro. "
        "Rao that la `signer == pending_root`: chinh chu ky la bang chung giu khoa rieng "
        "(quyet dinh 11).",
    "authority::init_delegation_registry":
        "Kiem `signer == @vnu` (tai khoan publish goi), khong kiem root. Dung: resource chi "
        "move_to vao @vnu duoc, va chi chay duoc MOT lan.",
}

# Bang vai tro x hanh dong, DUNG theo rao trong ma (xem flow cua tung entry).
ROLE_TABLE = [
    ("`did_registry::register_did`", "bat ky dia chi, chi cho CHINH MINH",
     "chuoi DID ket thuc bang dia chi nguoi ky (2011); CID hop le (2008); hash 32 byte (4001); "
     "chua tung co DID bi thu hoi (2013) va khong co DID con song (2007)"),
    ("`update_did_document`, `suspend_own_did`, `reactivate_own_did`", "chu DID",
     "DID ACTIVE (2003) cho update / suspend; reactivate chi khi chinh chu da khoa (2010)"),
    ("`authority::grant_admin`", "root",
     "dich co DID ACTIVE (2006 / 2003); dich khong phai root va khong giu vai tro issuer con song (1016); "
     "dich chua la admin con song (1003)"),
    ("`authority::revoke_admin`", "root",
     "dich la admin, da tung duoc cap (1002); ban ghi hien hanh chua REVOKED (1009)"),
    ("`propose_root`, `cancel_root_transfer`", "root",
     "ung vien khac 0x0 va khac root (1021), khong giu vai tro con song (1016); huy thi phai co de cu (1014)"),
    ("`accept_root`", "dia chi dang duoc de cu, TU KY",
     "co de cu dang cho (1014); nguoi ky == pending_root (1015); nguoi ky khong giu vai tro con song (1016)"),
    ("`approve_issuer`",
     "root (moi mask); admin (tru bit uy quyen 32); issuer co bit 32 (mask con, han khong qua han cha)",
     "mask hop le (1020); expires_at == 0 hoac trong tuong lai (1012); nguoi cap hop le "
     "(1011 / 2006 / 2003 / 1005 / 1006 / 1012 / 1019 / 1017 / 1013, xem `approver_parent_role`); "
     "bit 32 chi root cap (1001); co uy quyen thi bat buoc CID + hash 32 byte (2008 / 4001); "
     "DID dich ACTIVE (2006 / 2003); dich khong giu vai tro khac (1016); dich chua la issuer con song (1004); "
     "cap qua uy quyen chi cho dia chi CHUA TUNG la issuer (1011)"),
    ("`suspend_issuer`, `revoke_issuer`", "admin ACTIVE hoac root; issuer cha hien hanh cua sub-issuer",
     "ban ghi issuer ton tai (1005), chua REVOKED (1008); suspend can dang ACTIVE (1006)"),
    ("`reactivate_issuer`", "CHI admin ACTIVE hoac root", "ban ghi dang SUSPENDED (1007)"),
    ("`admin_suspend_did`, `admin_reactivate_did`, `admin_revoke_did`", "root; admin ACTIVE",
     "nguoi goi la root hoac admin ACTIVE co DID ACTIVE (2003 / 1010); dich khong phai root (1018); "
     "dich la admin con song thi CHI root (1018); dich co DID (2006) va chua REVOKED (2005); "
     "suspend can DID ACTIVE (2003; hoac tiep quan khoa cua chu); reactivate can DID SUSPENDED (2004) "
     "va khong do chinh chu khoa (2012)"),
    ("`vc_anchor::anchor_batch`", "issuer ACTIVE (DID ACTIVE, chua het han, cha con hop le)",
     "root 32 byte (4001); vc_type dung mot bit (1020) va nam trong mask (1013); lo 1..256 chi so tang "
     "nghiem ngat (3011); root chua neo (3017); moi chi so chua cap va chua vuot 131072 (3021 / 3020)"),
    ("`vc_anchor::reissue`", "issuer ACTIVE nhu tren; chi so cu la cua CHINH MINH hoac cua sub-issuer cua minh",
     "root 32 byte (4001); vc_type dung mot bit (1020) va nam trong mask (1013); root chua neo (3017); "
     "sai quyen voi chi so cu (3025); chi so cu da cap (3026), chua thu hoi (3004), khong tam ngung (3027); "
     "chi so moi chua cap va chua vuot 131072 (3021 / 3020); admin KHONG dung duoc duong nay"),
    ("`status_list::revoke`, `suspend`",
     "issuer tu xu ly danh sach cua minh (het han van duoc); admin ACTIVE hoac root; issuer cha hien hanh",
     "lo hop le (3011); ly do toi da 64 byte (3024); danh sach ton tai (3022); "
     "dung quyen (3025); issuer tu xu ly va issuer cha phai con ACTIVE (1006)"),
    ("`status_list::reinstate`", "CHI admin ACTIVE hoac root",
     "lo hop le (3011); ly do (3024); danh sach ton tai (3022); nguoi goi la root hoac admin ACTIVE co DID ACTIVE "
     "(2003 / 1010); chi so da thu hoi thi bi bo qua"),
    ("`vc_anchor::admin_revoke_root`", "admin ACTIVE hoac root",
     "nguoi goi la root hoac admin ACTIVE co DID ACTIVE (2003 / 1010); "
     "ly do toi da 64 byte (3024); goc ton tai (3018) va chua thu hoi (3019)"),
]


def md_escape(s):
    return str(s).replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def sig_params(f):
    return ", ".join("%s: %s" % (p["name"], p["type"]) for p in f["params"]) or "-"


def main():
    import build as B
    from d_utils import ERROR_TABLE, ERROR_NOTE

    inv = json.load(open(os.path.join(OUT, "inventory.json"), encoding="utf-8"))
    meta = inv["meta"]
    index = {f["qualified"]: f for m in inv["modules"] for f in m["functions"]}
    st = meta["thong_ke"]
    svgs = {os.path.basename(p) for p in glob.glob(os.path.join(OUT, "svg", "*.svg"))}
    n_mmd = len(glob.glob(os.path.join(OUT, "mmd", "*.mmd")))
    n_svg = len(svgs)
    n_key = sum(1 for m in inv["modules"] for s in m["structs"] if "key" in s["abilities"])
    mods = {m["name"]: m for m in inv["modules"]}
    biz = [m for m in inv["modules"] if m["name"] not in ("errors", "constants")]
    test_only = meta.get("test_only", {})
    pkg = meta["package"]

    L = []
    A = L.append
    A("# So do kien truc hop dong Move - VNU-Trust v2")
    A("")
    A("Goi `%s` %s, %d module: `%s`. Goi v2 thay `vc_registry` cua goi v1 (luu tung VC tren chuoi)" % (
        pkg, meta["version"], st["modules"], "`, `".join(m["name"] for m in inv["modules"])))
    A("bang **`vc_anchor`** (neo goc Merkle theo lo) va **`status_list`** (trang thai tung chi so theo")
    A("W3C Bitstring Status List). Chuoi khong biet holder cua van bang nao.")
    A("")
    A("Toan bo tai lieu nay **sinh tu `sources/*.move`**, khong lay tu `tests/` va khong lay tu")
    A("ham `#[test_only]`. Nguon du lieu duy nhat la [`inventory.json`](inventory.json);")
    A("so do, bang tra cuu va trang xem deu sinh lai duoc bang `gen/`:")
    A("")
    A("```bash")
    A("cd docs/diagrams/gen")
    A("python3 build.py     # -> ../inventory.json  (co buoc TU KIEM dem `fun` bang grep)")
    A("python3 mmd.py       # -> ../mmd/*.mmd  (+ gen/mermaid.json)")
    A("python3 readme.py    # -> ../README.md")
    A("MMDC=<...>/node_modules/.bin/mmdc PPTR=<...>/pptr.json ./render.sh   # ../mmd/*.mmd -> ../svg/*.svg")
    A("python3 html.py      # -> ../index.html  (nhung moi SVG trong ../svg/)")
    A("```")
    A("")
    A("Thu tu dung: `build` -> `mmd` -> `render.sh` -> `html` (vi `html.py` nhung SVG da")
    A("render vao trang xem) va `readme` bat cu luc nao sau `build` va `mmd`. `render.sh` nhan them")
    A("ten tep de chi render lai mot vai so do, vd `./render.sh 00-overview 30-data-model`.")
    A("Chay khong tham so thi render tat ca va xoa SVG mo coi (khong con `.mmd` tuong ung).")
    A("")
    A("**Cach chong chu bi cat.** `render.sh` render voi `gen/mermaid.json`: `htmlLabels:false`, font")
    A("monospace 14 px. Nhan thanh `<text>` SVG (khong con `<foreignObject>`), chi ngat dong o `<br/>`,")
    A("nen `mmd.py` TU ngat moi nhan node / note (toi da 38 ky tu moi dong; nhan canh toi da 30;")
    A("ten dai nhu `did_registry::admin_revoke_did` ngat sau `::`).")
    A("Khong dung hau xu ly SVG: nhan la `<text>` nen khong bi cat.")
    A("Khong dung thuc the HTML (`&lt;`, `&amp;`) trong nhan vi che do nhan SVG co the hien nguyen van;")
    A("`<`, `>`, `&` duoc doi sang ky tu Unicode / tu thuong. Dat `VNU_ELK=1` khi chay `mmd.py` neu muon")
    A("bat lai bo ve ELK.")
    A("")
    A("Bo cuc thu muc:")
    A("")
    A("```")
    A("docs/diagrams/")
    A("|-- README.md        tep nay: bang tra cuu + canh bao")
    A("|-- index.html       trang xem tong hop, MOT tep tu chua (mo bang file:// cung chay)")
    A("|-- inventory.json   du lieu goc, moi thu khac sinh ra tu day")
    A("|-- mmd/             %d tep nguon Mermaid" % n_mmd)
    A("|-- svg/             %d tep SVG da render" % n_svg)
    A("`-- gen/             bo sinh (python3) + mermaid.json + render.sh")
    A("```")
    A("")
    A("## 1. So lieu")
    A("")
    A("| Muc | So luong |")
    A("|---|---|")
    A("| Module (trong `sources/`) | %d |" % st["modules"])
    A("| Ham (khong tinh `#[test_only]`) | %d |" % st["functions"])
    A("| `public entry` | %d |" % st["entry_functions"])
    A("| `#[view]` | %d |" % st["view_functions"])
    A("| Struct (gom %d resource `has key`) | %d |" % (n_key, st["structs"]))
    A("| Event (`#[event]`) | %d |" % st["events"])
    A("| Ma abort (hang so trong `vnu::errors`) | %d |" % st["error_codes"])
    A("")
    A("Phan bo theo module:")
    A("")
    A("| Module | Tep | Ham | entry | view | friend | public | private | Struct | Event |")
    A("|---|---|---|---|---|---|---|---|---|---|")
    for m in inv["modules"]:
        k = lambda kind: sum(1 for f in m["functions"] if f["kind"] == kind)
        A("| `%s` | `%s` | %d | %d | %d | %d | %d | %d | %d | %d |"
          % (m["name"], m["file"], len(m["functions"]), k("entry"), k("view"),
             k("friend"), k("public"), k("private"), len(m["structs"]), len(m["events"])))
    A("")
    A("Dia chi co ten (`Move.toml`): %s - dien luc publish." % ", ".join(
        "`%s = \"_\"`" % k for k in meta["named_addresses"]))
    A("`root_admin = 0x0` thi `init_module` lay **chinh nguoi publish** lam root (F-00).")
    dep = meta["dependencies"][0]
    A("Phu thuoc ngoai duy nhat: `%s`" % dep["name"])
    A("(`%s`, rev `%s`, subdir `%s`)." % (dep["git"].replace("https://github.com/", ""), dep["rev"], dep["subdir"]))
    A("")

    # ---------------- so do
    A("## 2. So do")
    A("")

    def link(name):
        svg = name.replace(".mmd", ".svg")
        if svg in svgs:
            return "[SVG](svg/%s) &middot; [mmd](mmd/%s)" % (svg, name)
        return "[mmd](mmd/%s) (chua render)" % name

    A("### Tong quan")
    A("")
    A("| So do | Noi dung |")
    A("|---|---|")
    A("| %s | %d module, canh goi thuc giua cac module (lay tu `calls`), `use` sang errors / constants, `friend` ghi trong nhan node |"
      % (link("00-overview.mmd"), st["modules"]))
    A("| %s | `classDiagram`: %d struct, abilities, quan he chua/so huu, resource nao luu tai dau |"
      % (link("30-data-model.mmd"), st["structs"]))
    A("")
    A("### Call graph theo module")
    A("")
    A("Mau theo visibility: do = `public entry`, xanh dam = `public`, xanh nhat = `public` co")
    A("`#[view]`, cam = `public(friend)`, xam = `private`, vien net dut = `inline`, vang = node rut")
    A("gon cua module khac trong goi. Loi goi framework **khong** ve tren so do - xem bang tra cuu")
    A("muc 4.")
    A("")
    A("| So do | Nhom nghiep vu |")
    A("|---|---|")
    for m in inv["modules"]:
        groups = B.GROUPS[m["name"]]
        multi = len(groups) > 1
        for key, label, _members in groups:
            nm = "10-callgraph-%s%s.mmd" % (m["name"], ("-" + key) if multi else "")
            A("| %s | `%s` - %s |" % (link(nm), m["name"], label))
    A("")
    split = [m for m in inv["modules"] if len(B.GROUPS[m["name"]]) > 1]
    A("%s duoc tach theo nhom nghiep vu; cac module con lai (%s) co mot so do moi module." % (
        ", ".join("`%s` (%d ham)" % (m["name"], len(m["functions"])) for m in split),
        ", ".join("`%s` (%d ham)" % (m["name"], len(m["functions"])) for m in inv["modules"] if m not in split)))
    A("Ham tro giup dung chung xuat hien trong nhieu nhom - co y, de tung so do doc duoc doc lap.")
    A("")
    A("### Luong tung entry function")
    A("")
    A("Moi `public entry` mot so do `flowchart TD`: nguoi goi -> tung `assert!` (nhanh **khong dat**")
    A("di sang node ABORT kem ma loi) -> thay doi trang thai -> event -> ket qua.")
    A("")
    A("| Entry function | Module | So do |")
    A("|---|---|---|")
    for q in sorted(index):
        f = index[q]
        if f["kind"] != "entry":
            continue
        A("| `%s` | `%s` | %s |" % (f["name"], f["module"],
                                    link("20-flow-%s.mmd" % q.replace("::", "__"))))
    A("")
    A("Them cac ham **noi bo** co luong du phuc tap de co so do rieng (entry chuyen tiep sang chung):")
    A("")
    A("| Ham noi bo | So do |")
    A("|---|---|")
    for q in sorted(B.EXTRA_FLOWS):
        A("| `%s` | %s |" % (q, link("20-flow-%s.mmd" % q.replace("::", "__"))))
    A("")
    A("### Vong doi")
    A("")
    A("| So do | Doi tuong |")
    A("|---|---|")
    for key, desc in [
        ("did", "`DIDRecord.status`: ACTIVE / SUSPENDED (chu khoa hay admin khoa la hai nhanh khac nhau) / REVOKED vinh vien"),
        ("vc-index", "mot chi so trong `status_list`: chua cap -> ACTIVE -> SUSPENDED / REVOKED; REVOKED vinh vien; het han **khong co tren chuoi**"),
        ("root", "mot goc Merkle trong `AnchorRegistry`: chua neo -> ANCHORED -> REVOKED (doc lap voi bitstring)"),
        ("role-admin", "`RoleRecord` cua admin: ACTIVE / REVOKED, cap lai tao ban ghi moi version+1"),
        ("role-issuer", "`RoleRecord` cua issuer: ACTIVE / SUSPENDED / REVOKED + het han uy quyen"),
        ("root-transfer", "`Authority.pending_root`: chuyen quyen root hai buoc `propose_root` -> `accept_root`"),
    ]:
        A("| %s | %s |" % (link("40-lifecycle-%s.mmd" % key), desc))
    A("")
    A("### Trang xem tong hop")
    A("")
    A("[`index.html`](index.html) - mot tep tu chua: thanh ben theo nhom, nhung SVG inline, zoom")
    A("bang cuon chuot, keo de di chuyen, nut Fit / 100% / +/-, o tim ten ham (highlight node trong")
    A("so do dang mo) va panel chi tiet khi bam vao mot node (chu ky, goi toi, duoc goi boi, ma loi).")
    A("Mo bang `file://` cung chay - no doc `inventory.json` kem san trong tep.")
    A("")
    A("Panel chi tiet la MOT COT THAT ben phai, khong phai lop noi de len so do. Nut **Chi tiet** tren")
    A("thanh cong cu dong/mo cot do; `fit()` chay SAU khi cot mo/dong nen ti le luon tinh tren be")
    A("rong THAT cua khung xem. Bang va o trong panel tu xuong dong, khong cat chu.")
    A("")

    # ---------------- luong nghiep vu
    A("## 3. Luong nghiep vu")
    A("")
    A("Tu dau den cuoi, theo thu tu goi trong thuc te (moi buoc ghi ham entry va ma loi chinh):")
    A("")
    A("1. **Dang ky DID** - moi nguoi dung tu ky `did_registry::register_did`; chuoi DID bat buoc ket thuc")
    A("   bang dia chi nguoi ky; dia chi co DID da bi thu hoi thi khong dang ky lai duoc (2013).")
    A("2. **Root cap admin** - `authority::grant_admin` (chi root; dich phai co DID ACTIVE). Root doi nguoi")
    A("   bang `propose_root` -> `accept_root` (hai buoc, nguoi nhan tu ky).")
    A("3. **Phe duyet issuer** - `authority::approve_issuer` do root, admin, hoac issuer cha co bit uy quyen 32")
    A("   (sub-issuer). Issuer duoc cap mot mask cac bit loai van bang va mot han (0 = khong han).")
    A("4. **Issuer neo lo** - `vc_anchor::anchor_batch(root, vc_type, indices)`: lo 1..256 van bang, goc Merkle")
    A("   tinh NGOAI chuoi. Chuoi chi luu goc, issuer, loai, so luong va cac chi so trong `status_list` cua")
    A("   issuer; **khong co holder, CID hay hash tung VC**. Holder nhan bang chung Merkle + chi so ngoai chuoi.")
    A("5. **Doi trang thai theo chi so** - `status_list::suspend` / `revoke` (issuer, admin/root, hoac issuer")
    A("   cha), `reinstate` (CHI admin/root). Chi so khong chuyen duoc bi bo qua, khong abort ca lo.")
    A("6. **Cap lai** - `vc_anchor::reissue`: trong MOT giao dich thu hoi chi so cu (ly do `replaced`) va neo goc")
    A("   moi cho DUNG mot chi so moi. Chuoi khong luu lien ket cu -> moi (chi co `VCReissuedEvent`).")
    A("7. **Admin thu hoi ca lo** - `vc_anchor::admin_revoke_root` (vd. issuer gian lan). Khong dung toi bitstring.")
    A("8. **Xac minh (ngoai chuoi)** - nguoi xac minh nhan tu holder bang chung Merkle + chi so, roi doi chieu")
    A("   `get_root` (goc ton tai, chua thu hoi) va `get_status` / `get_status_list` (bitstring), cung trang thai issuer.")
    A("")
    A("Ai duoc lam gi, DUNG theo rao trong ma (admin = admin ACTIVE co DID ACTIVE; root khong can DID):")
    A("")
    A("| Hanh dong | Ai goi duoc | Dieu kien bat buoc (ma loi) |")
    A("|---|---|---|")
    for act, who, cond in ROLE_TABLE:
        A("| %s | %s | %s |" % (act, md_escape(who), md_escape(cond)))
    A("")
    A("Quyet dinh #12 (thu hoi luon de hon cap): `anchor_batch` / `reissue` dung `assert_is_active_issuer`")
    A("(xet het han, cha con hop le); `revoke` / `suspend` cua issuer tu xu ly chi dung")
    A("`assert_can_manage_own_vcs` (DID ACTIVE + ban ghi ACTIVE, **khong** xet het han).")
    A("")

    # ---------------- bang tra cuu
    A("## 4. Bang tra cuu ham")
    A("")
    A("`G` = goi toi (trong goi), `DGB` = duoc goi boi (trong goi). Loi goi framework")
    A("(`std::*`, `aptos_std::*`, `aptos_framework::*`) nam o cot rieng.")
    A("")
    for m in inv["modules"]:
        A("### `vnu::%s`" % m["name"])
        A("")
        if m["note"]:
            A("> %s" % m["note"])
            A("")
        if m["name"] in ("errors", "constants"):
            A("Module khong co storage, khong goi ham nao khac trong goi.")
            A("")
            if m["name"] == "errors":
                A("| Ma | Hang so | Accessor | Nhom | Y nghia (theo ma) |")
                A("|---|---|---|---|---|")
                for c, n, g, a in ERROR_TABLE:
                    A("| %d | `%s` | `errors::%s()` | %s | %s |" % (n, c, a, g, md_escape(ERROR_NOTE.get(c, ""))))
                A("")
            else:
                A("| Ham | Tra ve | Gia tri | Ghi chu |")
                A("|---|---|---|---|")
                for f in m["functions"]:
                    A("| `%s()` | `%s` | %s | %s |" % (
                        f["name"], ", ".join(f["returns"]) or "-",
                        next((c["value"] for c in m["constants"] if c["name"] == f["name"]), "-"),
                        md_escape(f["note"])))
                A("")
            continue

        A("| Ham | Visibility | Tham so | Tra ve | acquires | G | DGB | Ma loi | Event |")
        A("|---|---|---|---|---|---|---|---|---|")
        order = {"entry": 0, "friend": 1, "view": 2, "public": 3, "private": 4}
        for f in sorted(m["functions"], key=lambda x: (order[x["kind"]], x["name"])):
            errs = ", ".join("%d" % e["code"] for e in f["errors"]) or "-"
            A("| `%s` | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                f["name"], md_escape(f["visibility"]), md_escape(sig_params(f)),
                md_escape(", ".join(f["returns"]) or "-"),
                ", ".join(f["acquires"]) or "-",
                md_escape(", ".join("`%s`" % c for c in f["internal_calls"]) or "-"),
                md_escape(", ".join("`%s`" % c for c in f["called_by"]) or "-"),
                errs,
                ", ".join("`%s`" % e for e in f["events"]) or "-"))
        A("")
        A("<details><summary>Loi goi framework cua module <code>%s</code></summary>" % m["name"])
        A("")
        A("| Ham | Goi framework |")
        A("|---|---|")
        for f in sorted(m["functions"], key=lambda x: x["name"]):
            if f["external_calls"]:
                A("| `%s` | %s |" % (f["name"], ", ".join("`%s`" % c for c in f["external_calls"])))
        A("")
        A("</details>")
        A("")

    # ---------------- canh bao
    A("## 5. Canh bao")
    A("")
    A("### 5.1 Ham `private` / `public(friend)` khong ai goi (ma chet)")
    A("")
    dead_priv = [f for m in inv["modules"] for f in m["functions"]
                 if f["kind"] in ("private", "friend") and not f["called_by"]
                 and f["name"] not in ("init_module",)]
    if dead_priv:
        A("| Ham | Visibility | Danh gia |")
        A("|---|---|---|")
        for f in sorted(dead_priv, key=lambda x: x["qualified"]):
            A("| `%s` | %s | CAN XAC NHAN |" % (f["qualified"], f["visibility"]))
    else:
        A("**Khong co.** Moi ham `private` va `public(friend)` deu co it nhat mot noi goi trong goi.")
    A("")
    A("`init_module` cua %d module nghiep vu khong co noi goi nao trong ma nguon - **dung**:" % len(biz))
    A("may ao Move goi no mot lan khi publish. Goi v2 la goi publish moi nen `init_module` tao moi resource")
    A("(`init_authority` tao ca `Authority` va `DelegationRegistry`); `init_delegation_registry` la entry")
    A("khoi tao rieng con lai, danh cho truong hop nang cap goi cu thieu resource do.")
    A("")
    A("### 5.2 Ham `public` / ma loi co le thua")
    A("")
    used_codes = {e["code"] for m in inv["modules"] for f in m["functions"] for e in f["errors"]}
    unused = [(n, c) for (c, n, _g, _a) in ERROR_TABLE if n not in used_codes]
    A("| Ham / ma | Van de | Danh gia |")
    A("|---|---|---|")
    if unused:
        A("| %s | accessor `public`, **inventory khong khai bao ham nao abort bang cac ma nay** (chua dung) | CAN XAC NHAN: giu lai vi `public` thi **khong xoa duoc** khi nang cap `compatible` |"
          % ", ".join("`errors::%s()` (%d)" % (next(a for (c2, n2, _g, a) in ERROR_TABLE if n2 == n), n) for n, _c in unused))
    A("| `status_list::is_used` | `public` (khong phai `#[view]`), chi `vc_anchor::is_index_used` goi | Co y: view cua `vc_anchor` chuyen tiep sang day |")
    A("")
    A("### 5.3 Entry function khong kiem vai tro (root / admin / issuer); rao la chu ky hoac `signer == @vnu`")
    A("")
    A("| Entry | Danh gia |")
    A("|---|---|")
    for q in sorted(ENTRY_NO_ROLE_CHECK):
        A("| `%s` | %s |" % (q, ENTRY_NO_ROLE_CHECK[q]))
    A("")
    A("Con lai **%d/%d** entry function deu co rao quyen tuong minh:"
      % (st["entry_functions"] - len(ENTRY_NO_ROLE_CHECK), st["entry_functions"]))
    A("`assert_root` (chi root), `admin_error` / `assert_is_active_admin` (root hoac admin ACTIVE),")
    A("`assert_is_active_issuer` (issuer hop le, dung o `anchor_batch` / `reissue`),")
    A("`status_list::assert_can_change` (issuer tu xu ly, admin/root, hoac `is_current_parent`),")
    A("`is_current_parent` (issuer cha cua sub-issuer, dung o `reissue`).")
    A("")
    A("### 5.4 Nhanh khong con duong cham toi")
    A("")
    A("| Vi tri | Noi dung |")
    A("|---|---|")
    A("| `did_registry::register_did`, `assert!(!contains(did_string_to_id, did_string))` -> `E_DID_ALREADY_REGISTERED` (2001) | Tu C1, chuoi DID bat buoc ket thuc bang dia chi chu **va** moi dia chi chi dang ky mot lan, nen khong con dau vao nao cham toi duoc rao nay. Giu lai lam lop phong thu thu hai |")
    A("")
    A("### 5.5 Diem khac dang luu y (khong phai loi, nhung de doc sai)")
    A("")
    A("| Diem | Noi dung |")
    A("|---|---|")
    A("| `authority::current` / `current_mut` | **Abort cua `smart_table`** (khong phai ma loi cua goi, nen giao dien khong dich duoc) neu `index` chua co `addr`. Phan lon noi goi co `smart_table::contains` ngay truoc do, hoac di sau mot rao (`is_live`, `own_issuer_error`, `delegator_error`) da kiem. Ngoai le: `assert_can_manage_own_vcs` goi `current` **khong co** rao trong than ham - an toan nho MOT TIEN DIEU KIEN CUA HAM GOI: `status_list::assert_can_change` chi goi no khi danh sach cua `issuer` da ton tai (E_LIST_NOT_FOUND 3022 - danh sach chi sinh ra khi dia chi da qua `assert_is_active_issuer`) va nguoi goi la chinh issuer do hoac `is_current_parent` da dung; bang `issuers` khong bao gio xoa phan tu. Chu thich trong ma ghi ro dieu nay. **CAN XAC NHAN** neu sau nay co them noi goi thu ba |")
    A("| `status_list::change` | Muc khong chuyen duoc (`can_apply` sai) bi dua vao `skipped`, **khong abort ca lo**; `version` va `updated_at` van tang, `StatusChangedEvent` van phat ke ca khi `changed` rong |")
    A("| Thu hoi de len tam ngung | `revoke` khong xoa bit `suspended`: muc da thu hoi tu SUSPENDED giu ca hai bit, van doc la thu hoi. `reinstate` bo qua muc da thu hoi |")
    A("| `vc_anchor::reissue` | Chuoi **khong luu** lien ket cu -> moi (chi co `VCReissuedEvent`, indexer dung lai). Chi so cu dang tam ngung bi tu choi (3027): phai admin `reinstate` truoc |")
    A("| Goc da thu hoi | `admin_revoke_root` KHONG doi bitstring va khong cho neo lai cung goc (3017). Nguoi xac minh phai doi chieu **ca** `get_root` **lan** `get_status` |")
    A("| Thu tu bit | Theo W3C Bitstring Status List: chi so 0 la bit **trai nhat** cua byte 0, mat na `128 >> (i % 8)`; 64 khoi x 256 byte moi bitstring |")
    A("| `get_roles_paginated`, `get_dids_paginated` | Da co tren chuoi nhung chua noi nao trong goi goi toi. Khi so ban ghi vuot 500 thi cac view liet ke toan bo se abort `E_RESULT_TOO_LARGE` (4005) |")
    A("| `authority::parent_role_of` | Khong abort khi `DelegationRegistry` chua ton tai - tra `none`. Nho vay goi chua khoi tao resource do van chay duoc |")
    A("")
    A("## 6. Gioi han cua tai lieu nay")
    A("")
    A("- Pham vi la `sources/*.move`. `tests/` va ham `#[test_only]` **bi loai** theo yeu cau:")
    A("  %s ham `#[test_only]` khong nam trong bang nao o day." % ", ".join(
        "`%s` %d" % (n, test_only.get(n, 0)) for n in [m["name"] for m in biz]))
    A("- Cot `G` / `DGB` chi tinh **loi goi tinh trong ma nguon**. Ham `inline` cua")
    A("  `vnu::constants` duoc nhung tai cho khi bien dich, nen tren bytecode khong co lenh goi")
    A("  tuong ung - so do van ve canh de nguoi doc thay quan he logic.")
    A("- Loi goi toi `vnu::errors::*` khong ve trong `calls`; quan he voi `errors` / `constants` ve bang canh `use`.")
    A("- Thu tu `assert!` trong cac so do luong lay **dung thu tu trong ma nguon**: thu tu nay la")
    A("  mot phan cua hop dong API, doi thu tu la doi ma loi tra ve cho cung mot dau vao sai.")
    A("  Dan `[:dong]` trong so do la so dong trong `sources/*.move` luc sinh tai lieu.")
    A("- Tai lieu **khong** doi chieu voi bytecode da deploy; cong cu doi chieu ABI / mo phong tren")
    A("  fullnode nam ngoai bo sinh nay.")
    A("")
    txt = "\n".join(L) + "\n"
    open(os.path.join(OUT, "README.md"), "w", encoding="utf-8").write(txt)
    print("-> ../README.md  (%d dong, %d KB)" % (txt.count("\n"), len(txt.encode()) // 1024))
    if dead_priv:
        print("   ma chet private/friend: %s" % [f["qualified"] for f in dead_priv])


if __name__ == "__main__":
    main()
