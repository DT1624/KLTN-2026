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

# song-song.py la bo dieu khien chay song song (khong co danh sach muc rieng): bo qua
SCRIPTS = sorted(f[:-3] for f in os.listdir(MUT) if f.endswith(".py") and not f.startswith("_") and f != "song-song.py")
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
    """Danh sách mục mà chính script đưa cho kiem_mau (không chép lại dữ liệu)."""
    ma = ("import sys, json; sys.path.insert(0, sys.argv[1]); import _guard, runpy\n"
          "def f(s, items): print(json.dumps(items)); return 0\n"
          "_guard.kiem_mau = f; p = sys.argv[2]; sys.argv = [p, '--kiem-mau']; runpy.run_path(p, run_name='__main__')")
    r = subprocess.run([sys.executable, "-B", "-c", ma, MUT, os.path.join(MUT, script + ".py")], capture_output=True, text=True)
    return [(m[0], os.path.relpath(m[1], ROOT), m[2]) for m in json.loads(r.stdout)]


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

# 2. Một bản logic: script không tự đếm/thay mẫu, phải qua _guard.mutated_text.
for s in SCRIPTS:
    src = open(os.path.join(MUT, s + ".py"), encoding="utf-8").read()
    ca(f"{s}: lượt chạy thật dùng chung _guard.mutated_text", "_guard.mutated_text(" in src and not re.search(r"\.count\((?!\s*['\"])", src),
       "thiếu _guard.mutated_text hoặc còn tự đếm bằng .count(...)")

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
    for f in os.listdir(MUT):
        if f.endswith(".py"):
            os.makedirs(os.path.join(tam, "tests", "mutation"), exist_ok=True)
            shutil.copy2(os.path.join(MUT, f), os.path.join(tam, "tests", "mutation", f))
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

print(f"{dat}/{tong} ca đạt")
sys.exit(0 if dat == tong else 1)
