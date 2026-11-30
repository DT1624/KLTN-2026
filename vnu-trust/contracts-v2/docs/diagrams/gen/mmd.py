# -*- coding: utf-8 -*-
"""Sinh toan bo tep .mmd tu inventory.json (goi v2: authority, did_registry,
vc_anchor, status_list, errors, constants).

Render bang mermaid-cli voi `htmlLabels:false`: nhan thanh <text> SVG, CHI ngat dong
o `<br/>`, nen MOI nhan o day phai tu ngat dong bang `wrap()` (<= 38 ky tu/dong,
nhan canh <= 30). Chu bi cat trong foreignObject la ly do bo che do HTML.
"""
import json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
DIAG = os.path.abspath(os.path.join(HERE, ".."))   # docs/diagrams
OUT = os.path.join(DIAG, "mmd")                   # noi chua cac tep .mmd

NODE_W = 38      # so ky tu toi da moi dong trong nhan node / note
CHECK_W = 32     # hinh thoi no theo chieu ngang, nen ngat ngan hon
EDGE_W = 26      # nhan canh: mermaid cung 200px, o 12px (~7,22 px/ky tu) ~ 26 ky tu

# ------------------------------------------------------------------ cau hinh
# Cung noi dung voi gen/mermaid.json (render.sh truyen qua `-c`). Dat VNU_ELK=1
# de bat lai ELK; mac dinh dung dagre.
CONFIG = {
    "theme": "default",
    "htmlLabels": False,
    "flowchart": {"htmlLabels": False, "padding": 16, "nodeSpacing": 40, "rankSpacing": 50,
                  "wrappingWidth": 3000},
    "state": {"wrappingWidth": 3000},
    "class": {"htmlLabels": False, "wrappingWidth": 3000},
    "themeVariables": {
        "fontFamily": "DejaVu Sans Mono, Consolas, Menlo, monospace",
        "fontSize": "12px",
    },
}
if os.environ.get("VNU_ELK"):
    CONFIG["flowchart"]["defaultRenderer"] = "elk"

INIT = "%%{init: " + json.dumps(CONFIG, ensure_ascii=False) + "}%%"

CLASSDEF = """
    classDef entry fill:#fde2e1,stroke:#c0392b,stroke-width:2px,color:#000
    classDef view fill:#dbe9ff,stroke:#1f4fb0,stroke-width:1px,color:#000
    classDef pub fill:#bcd4ff,stroke:#1f4fb0,stroke-width:2px,color:#000
    classDef frnd fill:#ffe3c2,stroke:#cc6d1f,stroke-width:2px,color:#000
    classDef priv fill:#e9e9e9,stroke:#7a7a7a,stroke-width:1px,color:#000
    classDef inl fill:#e9e9e9,stroke:#7a7a7a,stroke-width:1px,stroke-dasharray:4 3,color:#000
    classDef ext fill:#fffbe6,stroke:#b8a000,stroke-width:1px,color:#000
    classDef abort fill:#ffd4d4,stroke:#a01c1c,stroke-width:1px,color:#000
    classDef io fill:#f3e8ff,stroke:#6b3fa0,stroke-width:1px,color:#000
"""

KIND_CLASS = {"entry": "entry", "view": "view", "public": "pub", "friend": "frnd", "private": "priv"}

BUSINESS = ["vc_anchor", "status_list", "authority", "did_registry"]
ROLE = {
    "vc_anchor": "neo lo van bang (goc Merkle)",
    "status_list": "trang thai VC theo chi so",
    "authority": "cay quyen root/admin/issuer",
    "did_registry": "vong doi DID",
}


# --------------------------------------------------------------- escape + wrap
def esc(s):
    """Nhan an toan cho mermaid, che do nhan SVG (khong HTML).

    KHONG dung thuc the HTML (&lt; &amp;): o che do nhan SVG chung co the hien
    nguyen van. Ky tu dac biet doi sang ky tu Unicode / tu thuong.
    """
    s = str(s)
    s = s.replace("%%", "%")
    s = s.replace("`", "'").replace('"', "'")
    s = s.replace(";", ",").replace("#", "so.")
    s = s.replace("{", "(").replace("}", ")")
    s = s.replace("|", " / ")
    s = s.replace("&&", " VA ")
    s = re.sub(r"&(?=[A-Za-z_])", "", s)         # &signer, &mut x -> bo dau tham chieu
    s = s.replace("&", " AND ")
    for a, b in (("<=", "≤"), (">=", "≥"), ("=>", "⇒"), ("->", "→"), ("<-", "←")):
        s = s.replace(a, b)
    s = s.replace("<", "‹").replace(">", "›")
    return s


def nid(q):
    return re.sub(r"[^A-Za-z0-9_]", "_", q)


def _split_long(tok, width):
    """Token dai hon `width` khong co khoang trang: ngat sau `::` / `.` / `_`, roi cat cung."""
    if len(tok) <= width:
        return [tok]
    parts = [p for p in re.split(r"(?<=::)|(?<=[._])", tok) if p]
    lines, cur = [], ""
    for p in parts:
        if cur and len(cur) + len(p) > width:
            lines.append(cur)
            cur = p
        else:
            cur += p
    if cur:
        lines.append(cur)
    out = []
    for ln in lines:
        while len(ln) > width:
            out.append(ln[:width])
            ln = ln[width:]
        out.append(ln)
    return out


def wrap(text, width=NODE_W):
    """Ngat `text` thanh cac dong <= width o khoang trang (xem _split_long cho token dai)."""
    toks = []
    for w in str(text).split():
        for i, p in enumerate(_split_long(w, width)):
            toks.append((p, " " if i == 0 else ""))
    out, cur = [], ""
    for p, glue in toks:
        if not cur:
            cur = p
        elif len(cur) + len(glue) + len(p) <= width:
            cur += glue + p
        else:
            out.append(cur)
            cur = p
    if cur:
        out.append(cur)
    return out or [""]


def lab(text, width=NODE_W):
    """Nhan: escape roi tu ngat dong, noi bang <br/>. Chap nhan `<br/>` co san lam ngat doan."""
    parts = str(text).split("<br/>")
    lines = []
    for p in parts:
        lines.extend(wrap(esc(p), width))
    return "<br/>".join(lines)


def legend_lines():
    return [
        '    subgraph LG["Chu thich mau"]',
        '        direction LR',
        '        L1["public entry"]:::entry',
        '        L2["public + view"]:::view',
        '        L3["public"]:::pub',
        '        L4["public(friend)"]:::frnd',
        '        L5["private"]:::priv',
        '        L6["inline"]:::inl',
        '        L7["module khac trong goi"]:::ext',
        '    end',
    ]


# ---------------------------------------------------------------- 00 overview
def overview(inv):
    mods = {m["name"]: m for m in inv["modules"]}

    def kcount(m, kind):
        return sum(1 for f in m["functions"] if f["kind"] == kind)

    def n_codes(m):
        return len({e["code"] for f in m["functions"] for e in f["errors"]})

    # Loi goi THUC giua cac module nghiep vu, lay tu inventory (khong ghi cung).
    cross = {}
    for m in inv["modules"]:
        if m["name"] not in BUSINESS:
            continue
        for f in m["functions"]:
            for c in f["internal_calls"]:
                dm, dn = c.split("::")
                if dm != m["name"] and dm in BUSINESS:
                    cross.setdefault((m["name"], dm), set()).add(dn)

    def node(m):
        lines = [m["name"], ROLE.get(m["name"], ""),
                 "%d entry . %d view" % (kcount(m, "entry"), kcount(m, "view")),
                 "%d ma abort trong ham" % n_codes(m)]
        if m["friends"]:
            lines.append("friend: " + ", ".join(x.split("::")[-1] for x in m["friends"]))
        # `use` module tien ich (tu dong `use` trong ma): ghi trong nhan thay vi ve canh,
        # vi canh toi cum tien ich cat ngang tieu de cum.
        dung = [u.split("::")[1] for u in m["uses"] if u in ("vnu::errors", "vnu::constants")]
        if dung:
            lines.append("dung: " + ", ".join(dung))
        return "<br/>".join("<br/>".join(wrap(esc(x), NODE_W)) for x in lines if x)

    n_fn = sum(len(m["functions"]) for m in inv["modules"])
    L = [INIT, "flowchart TB",
         "    %%%% Tong quan goi %s: %d module, %d ham. Canh lay tu inventory.json." % (
             inv["meta"]["package"], len(inv["modules"]), n_fn),
         ""]
    L.append('    subgraph PKG["goi vnu - Movement testnet"]')
    L.append('        subgraph NGHIEPVU["Module nghiep vu - co resource"]')
    for name in BUSINESS:
        L.append('            %s["%s"]' % (name, node(mods[name])))
    L.append('        end')
    L.append('        subgraph UTILS["Module tien ich - khong resource"]')
    em, cm = mods["errors"], mods["constants"]
    L.append('            errors["%s"]' % "<br/>".join([
        "errors",
        "%d ma abort" % len(em["constants"]),
        "%d accessor public" % len(em["functions"])]))
    L.append('            constants["%s"]' % "<br/>".join([
        "constants", "bit loai van bang", "%d ham inline" % len(cm["functions"])]))
    L.append('        end')
    L.append('    end')
    L.append('')
    L.append('    subgraph FW["AptosFramework"]')
    L.append('        fw_st["aptos_std<br/>smart_table"]')
    L.append('        fw_ev["aptos_framework<br/>event"]')
    L.append('        fw_ts["aptos_framework<br/>timestamp"]')
    L.append('        fw_std["std: signer, vector<br/>option, bcs"]')
    L.append('    end')
    L.append('')
    L.append('    %% Loi goi giua cac module (tu `calls` cua inventory)')
    for a in BUSINESS:
        for b in BUSINESS:
            names = sorted(cross.get((a, b), ()))
            if names:
                label = "<br/>".join("<br/>".join(wrap(esc(n), EDGE_W)) for n in names)
                L.append('    %s -->|"%s"| %s' % (a, label, b))
    L.append('')
    L.append('    %% `use` errors / constants: ghi trong nhan node ("dung: ..."), khong ve canh.')
    L.append('')
    L.append('    %% `friend` nam trong nhan node: ve them canh rieng thi nhan de len nhau.')
    for m in inv["modules"]:
        if m["friends"]:
            L.append('    %%%% %s khai friend: %s' % (m["name"], ", ".join(m["friends"])))
    L.append('')
    for m in BUSINESS:
        L.append('    %s --> FW' % m)
    L.append('')
    L.append('    classDef mod fill:#dbe9ff,stroke:#1f4fb0,stroke-width:2px,color:#000')
    L.append('    classDef util fill:#e9e9e9,stroke:#7a7a7a,stroke-width:1px,color:#000')
    L.append('    classDef fw fill:#fffbe6,stroke:#b8a000,stroke-width:1px,color:#000')
    L.append('    class %s mod' % ",".join(BUSINESS))
    L.append('    class errors,constants util')
    L.append('    class fw_st,fw_ev,fw_ts,fw_std fw')
    return "\n".join(L) + "\n"


# ---------------------------------------------------------- 10 call graph
def callgraph(mod, group_key, group_label, fns, all_index):
    names = {f["name"] for f in fns}
    L = [INIT, "flowchart LR",
         '    %%%% %s :: %s' % (mod["name"], group_label),
         '    %% Chi ve loi goi TRONG GOI. Loi goi framework (smart_table, event,',
         '    %% timestamp, signer, vector, option, bcs) xem bang tra cuu trong README.md.',
         '']
    buckets = [("entry", "public entry"), ("view", "public + view"),
               ("public", "public"), ("friend", "public(friend)"), ("private", "private / noi bo")]
    for kind, label in buckets:
        sel = [f for f in fns if f["kind"] == kind]
        if not sel:
            continue
        L.append('    subgraph %s_%s["%s"]' % (nid(group_key), kind, label))
        L.append('        direction TB')
        for f in sel:
            cls = KIND_CLASS[f["kind"]]
            if mod["name"] == "constants":
                cls = "inl"
            L.append('        %s["%s"]:::%s' % (nid(f["qualified"]), lab(f["name"]), cls))
        L.append('    end')
        L.append('')

    # node rut gon cho module khac trong goi
    ext = set()
    for f in fns:
        for c in f["internal_calls"]:
            cm = c.split("::")[0]
            if cm != mod["name"]:
                ext.add(c)
    if ext:
        L.append('    subgraph %s_ext["Goi sang module khac"]' % nid(group_key))
        L.append('        direction TB')
        for c in sorted(ext):
            L.append('        %s["%s"]:::ext' % (nid(c), lab(c)))
        L.append('    end')
        L.append('')

    # canh, khong trung lap
    seen = set()
    for f in fns:
        for c in f["internal_calls"]:
            cm, cn = c.split("::")
            if cm == mod["name"] and cn not in names:
                continue      # ham cung module nhung ngoai nhom nay
            key = (f["qualified"], c)
            if key in seen:
                continue
            seen.add(key)
            L.append('    %s --> %s' % (nid(f["qualified"]), nid(c)))
    L.append('')
    L.extend(legend_lines())
    L.append(CLASSDEF)
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- 20 flow
def _shape(kind, i, t):
    t = lab(t)
    if kind == "call":
        return '    %s[["%s"]]' % (i, t)
    if kind == "write":
        return '    %s[("%s")]' % (i, t)
    if kind == "event":
        return '    %s(["%s"])' % (i, lab("EVENT: " + str(t).replace("<br/>", " ")))
    if kind == "ret":
        return '    %s(["%s"])' % (i, lab("tra ve: " + str(t).replace("<br/>", " ")))
    if kind == "branch":
        return '    %s{{"%s"}}' % (i, t)
    return '    %s["%s"]' % (i, t)


def who_calls(f):
    p = f["params"]
    if p and p[0]["type"] == "&signer":
        return "Nguoi dung ky giao dich (%s: signer)" % p[0]["name"]
    return "Ham goi trong goi: " + (", ".join(f["called_by"]) or "khong co")


def flow(f):
    L = [INIT, "flowchart TD",
         '    %%%% %s - %s' % (f["qualified"], f["visibility"]),
         '    %% Tham so: ' + (", ".join("%s: %s" % (p["name"], p["type"]) for p in f["params"]) or "(khong)"),
         '    %% acquires: ' + (", ".join(f["acquires"]) or "(khong)"),
         '']
    L.append('    CALLER(["%s"]):::io' % lab(who_calls(f)))
    n_abort, n_node = 0, 0
    aborts = []

    def edge(a, b, label):
        if label:
            L.append('    %s -->|"%s"| %s' % (a, label, b))
        else:
            L.append('    %s --> %s' % (a, b))

    def run(steps, prev, label):
        """Ve tuan tu cac buoc; tra ve (nut cuoi, nhan canh cho, da ket thuc?).

        Kind dac biet (chi dung cho nhanh re):
          ["fork", text, yes_steps]  `if cond { yes_steps; return }`: canh "co" vao yes_steps
                                     (xong thi di thang toi DONE, hoac ket thuc o abort),
                                     canh "khong" tiep tuc xuong buoc ke tiep.
          ["abort", text, err]       ket thuc nhanh bang ABORT err (khong toi DONE).
        """
        nonlocal n_abort, n_node
        for st in steps:
            kind, text = st[0], st[1]
            node = "S%d" % n_node
            n_node += 1
            if kind == "check":
                L.append('    %s{"%s"}' % (node, lab(text, CHECK_W)))
                edge(prev, node, label)
                err = st[2] if len(st) > 2 else "abort"
                n_abort += 1
                an = "X%d" % n_abort
                aborts.append('    %s["%s"]:::abort' % (an, lab("ABORT " + str(err))))
                aborts.append('    %s -->|"khong dat"| %s' % (node, an))
                prev, label = node, "dat"
            elif kind == "fork":
                L.append('    %s{"%s"}' % (node, lab(text, CHECK_W)))
                edge(prev, node, label)
                p2, l2, ended = run(st[2], node, "co")
                if not ended:
                    edge(p2, "DONE", l2)
                prev, label = node, "khong"
            elif kind == "abort":
                n_abort += 1
                an = "X%d" % n_abort
                aborts.append('    %s["%s"]:::abort' % (an, lab("ABORT " + str(st[2]))))
                edge(prev, an, label)
                return prev, label, True
            else:
                L.append(_shape(kind, node, text))
                edge(prev, node, label)
                prev, label = node, None
        return prev, label, False

    prev, label, _ended = run(f["flow"], "CALLER", None)
    if not f["flow"]:
        L.append('    S0["%s"]' % lab(f["note"] or "khong co buoc kiem nao"))
        L.append('    CALLER --> S0')
        prev, label = "S0", None
    L.append('    DONE(["%s"]):::io' % ("thanh cong" if f["kind"] == "entry" else "ket thuc ham (tra ve)"))
    edge(prev, "DONE", label)
    L.append('')
    L.extend(aborts)
    L.append('')
    if f["events"]:
        L.append('    %% Su kien phat ra: ' + ", ".join(f["events"]))
    if f["state"]["writes"]:
        L.append('    %% Ghi: ' + "; ".join(f["state"]["writes"]))
    if f["state"]["creates"]:
        L.append('    %% Tao resource: ' + "; ".join(f["state"]["creates"]))
    L.append(CLASSDEF)
    return "\n".join(L) + "\n"


# ------------------------------------------------------------ 30 data model
def type_fmt(t):
    """Kieu Move -> kieu classDiagram (generic dung `~`, khong long nhau)."""
    t = t.replace("vector<u8>", "bytes").replace("vector<u64>", "u64[]").replace("vector<address>", "address[]")
    t = re.sub(r"Option<([^<>]+)>", r"Option~\1~", t)
    m = re.match(r"^SmartTable<(.+)>$", t)
    if m:
        t = "SmartTable~%s~" % m.group(1)
    return t


def edge_label(s):
    assert len(s) <= EDGE_W, "nhan canh qua dai (%d > %d): %s" % (len(s), EDGE_W, s)
    return esc(s)


def note_for(cls, text):
    return '    note for %s "%s"' % (cls, lab(text))


def data_model(inv):
    L = [INIT, "classDiagram",
         '    %% Resource (has key) luu TAI DIA CHI @vnu - chinh dia chi publish goi.',
         '    %% Struct khong co `key` nam BEN TRONG mot SmartTable cua resource.',
         '    direction TB', '']
    for m in inv["modules"]:
        for s in m["structs"]:
            res = "key" in s["abilities"]
            L.append('    class %s {' % s["name"])
            L.append('        <<%s>>' % ("resource" if res else "struct"))
            L.append('        +has %s' % "/".join(s["abilities"]))
            for fl in s["fields"]:
                L.append('        +%s %s' % (type_fmt(fl["type"]), fl["name"]))
            L.append('    }')
    L.append('')
    L.append('    %% quan he chua / so huu (khoa la gia tri, khong co khoa ngoai that)')
    L.append('    DIDRegistry "1" *-- "0..n" DIDRecord : %s' % edge_label("dids"))
    L.append('    Authority "1" *-- "0..n" RoleRecord : %s' % edge_label("roles"))
    L.append('    AnchorRegistry "1" *-- "0..n" RootRecord : %s' % edge_label("roots"))
    L.append('    StatusRegistry "1" *-- "0..n" IssuerList : %s' % edge_label("lists"))
    L.append('    Authority "1" --> "0..1" DelegationRegistry : %s' % edge_label("cung dia chi @vnu"))
    L.append('    DelegationRegistry ..> RoleRecord : %s' % edge_label("parent_role_of tro id"))
    L.append('    RoleRecord ..> DIDRecord : %s' % edge_label("owner can DID ACTIVE"))
    L.append('    RootRecord ..> RoleRecord : %s' % edge_label("issuer can vai tro ACTIVE"))
    L.append('    RootRecord ..> IssuerList : %s' % edge_label("chi so thuoc ds issuer"))
    L.append('')
    L.append(note_for("DIDRegistry", "Tao boi init_module. 3 bang: dids, did_string_to_id, owner_to_id. Khong bao gio xoa phan tu - DID cu bi thu hoi van tra cuu duoc."))
    L.append(note_for("Authority", "Tao boi init_module / init_authority. roles giu MOI ban ghi tung tao (vet kiem toan), admins va issuers chi tro toi ban ghi HIEN HANH."))
    L.append(note_for("DelegationRegistry", "init_authority tao ca hai resource luc publish. Entry init_delegation_registry con lai cho goi cu duoc nang cap (init_module khong chay lai)."))
    L.append(note_for("RootRecord", "Khong co holder, CID hay hash tung VC: chi goc Merkle, issuer, loai, so luong. Cac chi so lo chiem nam o status_list."))
    L.append(note_for("IssuerList", "3 bitstring (used, revoked, suspended), moi cai 131072 bit = 16384 byte = 64 khoi x 256 byte, khoi chua ghi la toan 0. Chi so khong truy ra nguoi giu VC."))
    L.append(note_for("DIDRecord", "Quan he *-- la quan he CHUA: ban ghi nam trong mot SmartTable cua resource, khoa la id tang dan, va KHONG BAO GIO bi xoa."))
    return "\n".join(L) + "\n"


# ------------------------------------------------------------ 40 lifecycle
RE_TRANS = re.compile(r"^(\s*)(\[\*\]|\w+)\s+-->\s+(\[\*\]|\w+)\s*:\s*(.*)$")
RE_DESC = re.compile(r"^(\s*)(\w+)\s*:\s*(.*)$")
RE_NOTE = re.compile(r"^(\s*)note\s+(right|left)\s+of\s+(\w+)\s*$")
RE_STATE = re.compile(r'^(\s*)state\s+"([^"]*)"\s+as\s+(\w+)\s*$')


def st_text(s):
    """Van ban sau ` : ` trong stateDiagram khong duoc chua `:` (mermaid loi cu phap)."""
    return s.replace("::", ".").replace(":", " -")


def fix_state(text):
    """Tu ngat dong moi nhan chuyen / mo ta / note cua stateDiagram (`<br/>`, <= 26 / 38 ky tu)."""
    lines = text.split("\n")
    out, i = [], 0
    while i < len(lines):
        ln = lines[i]
        m = RE_NOTE.match(ln)
        if m:
            body = []
            i += 1
            while i < len(lines) and lines[i].strip() != "end note":
                body.append(lines[i].strip())
                i += 1
            out.append("%snote %s of %s : %s" % (m.group(1), m.group(2), m.group(3), lab(st_text(" ".join(body)), NODE_W)))
            i += 1
            continue
        m = RE_TRANS.match(ln)
        if m:
            out.append("%s%s --> %s : %s" % (m.group(1), m.group(2), m.group(3), lab(st_text(m.group(4)), EDGE_W)))
        else:
            m = RE_STATE.match(ln)
            if m:
                out.append('%sstate "%s" as %s' % (m.group(1), lab(st_text(m.group(2)), EDGE_W), m.group(3)))
            else:
                m = RE_DESC.match(ln)
                if m:
                    out.append("%s%s : %s" % (m.group(1), m.group(2), lab(st_text(m.group(3)), EDGE_W)))
                else:
                    out.append(ln)
        i += 1
    return "\n".join(out)


_LIFECYCLES_RAW = {
    "did": """stateDiagram-v2
    %% Vong doi DIDRecord.status - did_registry::set_status la bang chuyen DUY NHAT.
    state "SUSPENDED (chu tu khoa)" as SUSPENDED_CHU
    state "SUSPENDED (admin khoa)" as SUSPENDED_ADMIN
    SUSPENDED_CHU : status = 2,<br/>suspended_by = chinh chu
    SUSPENDED_ADMIN : status = 2,<br/>suspended_by = admin
    [*] --> ACTIVE : register_did<br/>(moi dia chi DUNG MOT lan, C1)
    ACTIVE --> SUSPENDED_CHU : suspend_own_did<br/>suspended_by = chu
    SUSPENDED_CHU --> ACTIVE : reactivate_own_did<br/>(CHI chinh chu)
    ACTIVE --> SUSPENDED_ADMIN : authority.admin_suspend_did<br/>suspended_by = admin
    SUSPENDED_CHU --> SUSPENDED_ADMIN : authority.admin_suspend_did<br/>TIEP QUAN khoa cua chu (M-08)
    SUSPENDED_ADMIN --> ACTIVE : authority.admin_reactivate_did<br/>(chu KHONG mo duoc: E_NOT_SELF_SUSPENDED 2010)
    ACTIVE --> REVOKED : authority.admin_revoke_did
    SUSPENDED_CHU --> REVOKED : authority.admin_revoke_did
    SUSPENDED_ADMIN --> REVOKED : authority.admin_revoke_did
    REVOKED --> [*] : VINH VIEN - moi chuyen abort<br/>2005 qua set_status<br/>update_did_document 2003<br/>reactivate_own_did 2004<br/>dang ky lai 2013

    note right of REVOKED
        C1: dia chi do KHONG dang ky lai DID duoc
        (E_DID_PERMANENTLY_REVOKED 2013).
        Thu hoi DID cung thu hoi MOI vai tro (M-01).
        Loi thoat: dung vi moi, issuer cap lai VC bang vc_anchor::reissue.
    end note
    note left of ACTIVE
        update_did_document chay TRONG trang thai nay:
        version + 1, CAS bang expected_version.
    end note
""",
    "vc-index": """stateDiagram-v2
    %% Vong doi MOT CHI SO trong status_list cua issuer: bat 3 bit used / revoked / suspended.
    %% Moi chuyen trang thai do status_list::change (hoac mark_used / revoke_for_reissue).
    [*] --> CHUA_CAP : chi so 0..131071
    CHUA_CAP --> ACTIVE : status_list::mark_used<br/>(qua vc_anchor::anchor_batch<br/>hoac reissue). bit used bat
    ACTIVE --> SUSPENDED : suspend (issuer tu xu ly,<br/>admin/root, hoac issuer cha)<br/>bit suspended bat
    SUSPENDED --> ACTIVE : reinstate<br/>CHI admin hoac root<br/>(issuer tu mo la ne kiem toan)
    ACTIVE --> REVOKED : revoke (cung nhom nguoi nhu suspend)<br/>hoac vc_anchor::reissue<br/>(ly do 'replaced'). bit revoked bat
    SUSPENDED --> REVOKED : revoke<br/>(reissue tu choi: E_VC_SUSPENDED 3027)
    REVOKED --> [*] : VINH VIEN<br/>reinstate / suspend / revoke lai chi bi bo qua (skipped)

    note right of REVOKED
        revoke KHONG xoa bit suspended: muc da thu hoi tu SUSPENDED
        giu ca hai bit, van la REVOKED (revoked dung tren suspended).
        Khong ham nao xoa bit used hay bit revoked.
    end note
    note left of CHUA_CAP
        Chi so >= 131072 abort E_INDEX_OUT_OF_RANGE (3020).
        Chi so da cap abort E_INDEX_USED (3021).
        Het han KHONG co tren chuoi: ngay het han nam trong VC, nguoi xac minh tu kiem.
    end note
""",
    "root": """stateDiagram-v2
    %% Vong doi mot goc Merkle trong AnchorRegistry.roots - DOC LAP voi bitstring cua status_list.
    [*] --> CHUA_NEO
    CHUA_NEO --> ANCHORED : vc_anchor::anchor_batch<br/>hoac reissue<br/>(root 32 byte, chua tung neo)
    ANCHORED --> REVOKED : admin_revoke_root<br/>admin ACTIVE hoac root<br/>ly do toi da 64 byte
    REVOKED --> [*] : VINH VIEN<br/>E_ROOT_ALREADY_REVOKED (3019)

    note right of ANCHORED
        Goc da neo khong neo lai duoc, ke ca da thu hoi (E_ROOT_EXISTS 3017).
        Khong co ham sua hay xoa RootRecord ngoai thu hoi.
    end note
    note left of REVOKED
        Thu hoi goc KHONG doi bitstring: trang thai tung chi so doc lap.
        Nguoi xac minh phai doi chieu CA goc (get_root) LAN bitstring (get_status).
    end note
""",
    "role-admin": """stateDiagram-v2
    %% RoleRecord cua ADMIN. Admin chi co ROLE_ACTIVE(1) va ROLE_REVOKED(2).
    [*] --> ACTIVE_v1 : grant_admin (CHI root)<br/>version = 1, admin_count + 1
    ACTIVE_v1 --> REVOKED_v1 : revoke_admin (CHI root)<br/>authority.admin_revoke_did (keo theo, M-01)
    REVOKED_v1 --> ACTIVE_v2 : grant_admin lan nua<br/>BAN GHI MOI version = 2 (F-03/04)<br/>ban ghi cu GIU LAI trong roles
    ACTIVE_v2 --> REVOKED_v2 : revoke_admin
    REVOKED_v2 --> [*] : ... lap lai, version tang dan

    note right of ACTIVE_v1
        Dieu kien DUNG duoc quyen admin (admin_error):
        - la root: OK, khong can DID
        - hoac DID ACTIVE VA ban ghi hien hanh = ACTIVE
        Mat DID ACTIVE = mat quyen, khong doi ban ghi.
    end note
    note left of REVOKED_v1
        Ban ghi cu KHONG bi xoa khoi Authority.roles: do la vet kiem toan.
        Chi admins[dia chi] duoc tro sang ban ghi moi.
        admin_count KHONG giam.
    end note
""",
    "role-issuer": """stateDiagram-v2
    %% RoleRecord cua ISSUER: ROLE_ACTIVE(1), ROLE_SUSPENDED(3), ROLE_REVOKED(2).
    [*] --> ACTIVE : approve_issuer<br/>root (moi mask) / admin (tru bit 32) / issuer uy quyen (mask con)<br/>version = 1: issuer_count + 1
    ACTIVE --> SUSPENDED : suspend_issuer<br/>admin, HOAC issuer cha cua sub-issuer nay
    SUSPENDED --> ACTIVE : reactivate_issuer<br/>CHI admin
    ACTIVE --> REVOKED : revoke_issuer (admin / issuer cha)<br/>authority.admin_revoke_did (keo theo)
    SUSPENDED --> REVOKED : revoke_issuer (admin / issuer cha)
    REVOKED --> ACTIVE : approve_issuer lan nua = BAN GHI MOI (version + 1)<br/>issuer uy quyen KHONG lam duoc viec nay (E_NOT_AUTHORIZED 1011)

    state "HET HAN (tinh khi doc)" as HETHAN
    ACTIVE --> HETHAN : expires_at != 0 va now >= expires_at<br/>khong co giao dich nao
    HETHAN --> ACTIVE : khong co duong nao: phai approve_issuer lai

    note right of HETHAN
        own_issuer_error tra E_ISSUER_CAP_EXPIRED (1012): khong neo lo moi duoc (assert_is_active_issuer).
        NHUNG assert_can_manage_own_vcs KHONG xet han, nen issuer het han VAN thu hoi / tam ngung chi so cua minh trong status_list (quyet dinh 12: thu hoi luon de hon cap).
    end note
    note left of SUSPENDED
        M-06: bi tam ngung thi KHONG tu thu hoi / tam ngung chi so duoc nua (assert_can_manage_own_vcs doi ban ghi = ACTIVE). Ke giu khoa bi lo khong pha duoc van bang that, admin lam thay.
        Sub-issuer: cha SUSPENDED / REVOKED / het han thi moi sub mat quyen cap (bat bien 3, E_DELEGATOR_NOT_ACTIVE 1019).
    end note
""",
    "root-transfer": """stateDiagram-v2
    %% Authority.pending_root - chuyen quyen root HAI BUOC (quyet dinh 11).
    [*] --> KHONG_CO_DE_CU : init_module<br/>pending_root = 0x0
    KHONG_CO_DE_CU --> DANG_CHO : propose_root(new_root)<br/>CHI root. QUYEN CHUA DOI.<br/>ung vien != 0x0, != root, khong giu vai tro con song
    DANG_CHO --> KHONG_CO_DE_CU : cancel_root_transfer<br/>CHI root
    DANG_CHO --> DANG_CHO : propose_root lan nua<br/>ghi de ung vien cu
    DANG_CHO --> DA_CHUYEN : accept_root<br/>CHINH ung vien ky: chu ky la bang chung giu khoa rieng
    DA_CHUYEN --> KHONG_CO_DE_CU : root_admin = ung vien<br/>pending_root ve 0x0

    note right of DANG_CHO
        accept_root KHONG kiem vai tro nguoi goi: luc ky nhan, nguoi do CHUA phai root.
        Rao that la phep so dia chi nguoi ky voi pending_root (E_NOT_PENDING_ROOT 1015): chuyen mot buoc khong bao gio chung minh duoc nguoi nhan giu khoa.
        Kiem LAI role_conflict: tu luc de cu, dia chi nay co the vua duoc cap admin / issuer.
    end note
    note left of DA_CHUYEN
        Chuyen root KHONG lay mat quyen NANG CAP MA: quyen do thuoc tai khoan publish (@vnu), van la khoa trong ~/.vnu-trust-deployer (M-09).
    end note
""",
}

LIFECYCLES = {k: INIT + "\n" + fix_state(v) for k, v in _LIFECYCLES_RAW.items()}


def write_config():
    """Ghi gen/mermaid.json cung noi dung CONFIG (render.sh truyen qua -c)."""
    with open(os.path.join(HERE, "mermaid.json"), "w", encoding="utf-8") as fh:
        json.dump(CONFIG, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def main():
    inv = json.load(open(os.path.join(DIAG, "inventory.json"), encoding="utf-8"))
    index = {}
    for m in inv["modules"]:
        for f in m["functions"]:
            index[f["qualified"]] = f

    written = []

    os.makedirs(OUT, exist_ok=True)
    # Don cac .mmd cu (vd. 20-flow-vc_registry__* cua goi v1) de khong sot so do mo coi.
    for old in os.listdir(OUT):
        if old.endswith(".mmd"):
            os.remove(os.path.join(OUT, old))

    def w(name, text):
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as fh:
            fh.write(text)
        written.append(name)

    write_config()
    w("00-overview.mmd", overview(inv))

    import build as B
    for m in inv["modules"]:
        groups = B.GROUPS[m["name"]]
        multi = len(groups) > 1
        for key, label, members in groups:
            fns = [f for f in m["functions"] if members is None or f["name"] in members]
            fns.sort(key=lambda f: f["name"])
            nm = "10-callgraph-%s%s.mmd" % (m["name"], ("-" + key) if multi else "")
            w(nm, callgraph(m, key, label, fns, index))

    for q, f in sorted(index.items()):
        if f["kind"] == "entry" or q in B.EXTRA_FLOWS:
            w("20-flow-%s.mmd" % q.replace("::", "__"), flow(f))

    w("30-data-model.mmd", data_model(inv))
    for k, text in LIFECYCLES.items():
        w("40-lifecycle-%s.mmd" % k, text)

    print("Da ghi %d tep .mmd:" % len(written))
    for n in sorted(written):
        print("   " + n)


if __name__ == "__main__":
    main()
