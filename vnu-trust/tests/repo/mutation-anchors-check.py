#!/usr/bin/env python3
# TIER: static   (khong can CSDL, khong chay dot bien)
"""Kiểm neo đột biến: mọi mẫu trong tests/mutation/*.py còn áp được vào mã hiện tại, rồi tự chứng minh bước kiểm
này ĐỎ khi một neo lệch. Vài giây, không cần CSDL/Docker, không sửa tệp của cây mã (ca lệch làm trên bản sao tạm).

    python3 tests/repo/mutation-anchors-check.py
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MUT = os.path.join(ROOT, "tests", "mutation")
sys.path.insert(0, MUT)
import _guard  # noqa: E402

# Chi kiem neo cua cac muc con trong core.py (79+ muc A/C). Bang cu o engine/ chi dung de tra cuu, khong con ai chay.
SCRIPTS = ["core"]
ARCHIVE = ["contracts", "backend", "frontend", "ui"]   # may chay cu ma core.py dung lai: van phai dung _guard.mutated_text
dat = tong = 0


def ca(ten, ok, them=""):
    global dat, tong
    tong += 1
    dat += bool(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {ten}" + ("" if ok else f"  -> {them}"))


def kiem(root, script):
    """Chạy đúng lệnh CI chạy; PATH rỗng: lỡ gọi docker/aptos/tsx thì lỗi ngay."""
    r = subprocess.run([sys.executable, "-B", os.path.join(root, "tests", "mutation", script + ".py"), "--kiem-mau"],
                       capture_output=True, text=True, env={"PATH": "", "PYTHONUTF8": "1"}, timeout=60)
    return r.returncode, r.stdout + r.stderr


def muc_cua(script):
    """Danh sách (id, tệp nguồn tương đối, các cặp) mà core.py đưa cho kiem_mau (không chép lại dữ liệu)."""
    r = subprocess.run([sys.executable, "-B", os.path.join(MUT, script + ".py"), "--mau-json"], capture_output=True, text=True, env={"PATH": "", "PYTHONUTF8": "1"})
    return [(m[0], m[1], m[2]) for m in json.loads(r.stdout)]


def bam(root, tep):
    h = hashlib.sha256()
    for t in tep:
        with open(os.path.join(root, t), "rb") as f:
            h.update(f.read())
    return h.hexdigest()


muc = {s: muc_cua(s) for s in SCRIPTS}
tep_nguon = sorted({m[1] for ms in muc.values() for m in ms})
truoc = bam(ROOT, tep_nguon)

# 1. Cây mã hiện tại.
for s in SCRIPTS:
    rc, out = kiem(ROOT, s)
    print(out.strip())
    ca(f"{s}: mọi mẫu còn áp được", rc == 0 and re.search(rf"^{s}: (\d+)/\1 mau", out, re.M), "xem các dòng LỆCH ở trên")
ca("--kiem-mau không sửa tệp nguồn nào", bam(ROOT, tep_nguon) == truoc)

# 2. Một bản logic: không máy nào tự đếm/thay mẫu, phải qua _guard.mutated_text; core.py dùng _guard.kiem_mau.
for s in ARCHIVE:
    src = open(os.path.join(MUT, "engine", s + ".py"), encoding="utf-8").read()
    ca(f"engine/{s}: lượt chạy thật dùng chung _guard.mutated_text", "_guard.mutated_text(" in src and not re.search(r"\.count\((?!\s*['\"])", src),
       "thiếu _guard.mutated_text hoặc còn tự đếm bằng .count(...)")
src = open(os.path.join(MUT, "core.py"), encoding="utf-8").read()
ca("core: --kiem-mau đi qua _guard.kiem_mau, không tự đếm mẫu", "_guard.kiem_mau(" in src and not re.search(r"\.count\((?!\s*['\"])", src))

# 3. mutated_text: thay tuần tự, đếm trên bản đã thay.
tam = tempfile.mkdtemp(prefix="vnu-neo-")
try:
    p = os.path.join(tam, "x.txt")
    with open(p, "w", encoding="utf-8") as f:
        f.write("một hai hai")
    mt = _guard.mutated_text
    ca("thay tuần tự: cặp sau khớp chữ do cặp trước sinh ra", mt(p, [("một", "ba"), ("ba", "bốn")]) == ("bốn hai hai", None), str(mt(p, [("một", "ba"), ("ba", "bốn")])))
    ca("cặp trước xoá mất mẫu của cặp sau => lệch ở mẫu 2", "mau 2/2 xuat hien 0 lan" in (mt(p, [("một", ""), ("một", "x")])[1] or ""))
    ca("mẫu xuất hiện 2 lần => lệch", "xuat hien 2 lan" in (mt(p, [("hai", "x")])[1] or ""))
    ca("tệp không còn => lệch, không văng lỗi", "khong doc duoc" in (mt(p + ".mat", [("a", "b")])[1] or ""))
    ca("danh sách mục rỗng => đỏ", _guard.kiem_mau("rong", []) == 1)

    # 4. Trên bản sao: làm lệch ĐÚNG neo của một mục rồi chạy lại lệnh thật.
    for t in tep_nguon:
        os.makedirs(os.path.join(tam, os.path.dirname(t)), exist_ok=True)
        shutil.copy2(os.path.join(ROOT, t), os.path.join(tam, t))
    for d in ("", "engine"):
        os.makedirs(os.path.join(tam, "tests", "mutation", d), exist_ok=True)
        for f in os.listdir(os.path.join(MUT, d)):
            if f.endswith(".py"):
                shutil.copy2(os.path.join(MUT, d, f), os.path.join(tam, "tests", "mutation", d, f))
    for s in SCRIPTS:
        # Mục nhiều cặp nhất: làm hỏng cặp CUỐI, để chứng minh mọi cặp đều được kiểm.
        mid, tep, subs = max(muc[s], key=lambda m: len(m[2]))
        dich = os.path.join(tam, tep)
        goc = open(dich, encoding="utf-8", newline="").read()
        neo = subs[-1][0]
        for kieu, moi in (("mất neo", goc.replace(neo, neo[:-1] + "~")), ("neo lặp 2 lần", goc + neo)):
            with open(dich, "w", encoding="utf-8", newline="") as f:
                f.write(moi)
            rc, out = kiem(tam, s)
            ca(f"{s}: {kieu} ({mid}) => đỏ và nêu tên mục", rc == 1 and f"LỆCH {s} {mid} " in out, f"rc={rc}; {out[-300:]}")
        with open(dich, "w", encoding="utf-8", newline="") as f:
            f.write(goc)
        rc, out = kiem(tam, s)
        ca(f"{s}: trả lại neo => xanh", rc == 0, out[-300:])
finally:
    shutil.rmtree(tam, ignore_errors=True)

# 5. Chọn mục theo tệp đổi (giao diện CI dùng): --files nhận có/không tiền tố vnu-trust/, bỏ tệp ngoài vnu-trust, rỗng => "không có mục nào"
#    exit 0 và KHÔNG chạy lượt mốc (PATH rỗng: chạy mốc thì docker/aptos/tsx không thấy => vỡ).
def core(*args):
    r = subprocess.run([sys.executable, "-B", os.path.join(MUT, "core.py"), *args], capture_output=True, text=True, env={"PATH": "", "PYTHONUTF8": "1"})
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def ids(*args):
    rc, out, _ = core("--list", *args)
    return rc, [l.split("\t")[0] for l in out.splitlines() if "\t" in l]


rc1, a = ids("--files", "vnu-trust/frontend/src/lib/verify.ts")
rc2, b = ids("--files", "frontend/src/lib/verify.ts")
ca("--files: có và không có tiền tố vnu-trust/ chọn cùng tập, không rỗng", rc1 == 0 and rc2 == 0 and a == b and len(a) >= 5, f"{a} / {b}")
ca("--files verify.ts chọn đột biến TS đúng ý", {"c_verify_no_issuer_sig", "d_verify_null_is_ok", "f_verify_no_revoked_bit"} <= set(a) and not any(i.startswith("G-") for i in a), str(a))
_, g = ids("--files", "backend-go/internal/handlers/review.go")
ca("--files review.go chọn đúng mục Go của tệp đó", "G-self-recheck" in g and "M17-reissue-bo-CA-HAI-kiem-chuoi" in g and not any("_" in i for i in g), str(g))
_, m1 = ids("--files", "vnu-trust/frontend/src/lib/verify.ts\nvnu-trust/backend-go/internal/handlers/review.go")
ca("--files: nhiều tệp cách nhau xuống dòng", set(m1) == set(a) | set(g), str(m1))
_, m2 = ids("--files", "frontend/src/lib/verify.ts backend-go/internal/handlers/review.go")
ca("--files: nhiều tệp cách nhau dấu cách (một đối số)", set(m2) == set(m1))
_, m3 = ids("--files", "frontend/src/lib/verify.ts", "backend-go/internal/handlers/review.go")
ca("--files: nhiều đối số", set(m3) == set(m1))
_, ls_all = ids("--all")
_, k = ids("--files", "vnu-trust/frontend/src/lib/verify.ts", "vnu-trust/backend-go/internal/handlers/review.go", "--kind", "go")
ca("--kind lọc theo loại", set(k) == set(g))
_, t = ids("--files", "frontend/tests/verify-view-check.ts")
ca("--files tệp bộ test bắt đột biến chọn các mục của bộ đó (z1)", "z1_card_trusted_not_false" in t, str(t))
_, may = ids("--files", "vnu-trust/tests/mutation/engine/backend.py")
ca("--files: sửa máy chạy (engine/*.py, core.py, _guard.py) chọn mọi mục", len(may) == len(ls_all) and len(may) >= 100, str(len(may)))
_, ipf = ids("--files", "tests/mutation/ipfs_isolation.py", "tests/mutation/engine/BIEN-BAN.md")
ca("--files: ipfs_isolation.py và biên bản không kéo đột biến", ipf == [])
for ten, args in (("--files rỗng", ("--files", "")), ("--files toàn tệp ngoài vnu-trust", ("--files", ".github/workflows/x.yml\nKLTN_X/chapters/c1.tex")),
                  ("--files + --kind không có mục", ("--files", "vnu-trust/frontend/src/lib/verify.ts", "--kind", "go")),
                  ("--files tệp không đột biến", ("--files", "vnu-trust/docs/API.md"))):
    rc, out, err = core(*args)
    ca(f"{ten} => 'không có mục nào', exit 0, không chạy lượt mốc", rc == 0 and out == "không có mục nào", f"rc={rc} out={out!r} err={err[-200:]!r}")
rc, out, err = core("--files", "vnu-trust/frontend/src/lib/verify.ts", "--kind", "ts")
ca("có mục thì CHẠY lượt mốc (PATH rỗng => vỡ, exit 2, không phải 0)", rc == 2, f"rc={rc}")
rc, ls = ids("--all")
ca("--all liệt kê đủ cả bốn loại", rc == 0 and len(ls) == len(set(ls)) >= 100, f"{len(ls)} mục")

print(f"{dat}/{tong} ca đạt")
sys.exit(0 if dat == tong else 1)
