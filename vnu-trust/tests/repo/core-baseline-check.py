#!/usr/bin/env python3
# Luot moc cua tests/mutation/core.py (chay tren ma goc, truoc moi dot bien) ma NEM NGOAI LE, thoat som (SystemExit) hay tra do
# phai cho exit 2 ("vo"/tu choi), KHONG duoc ra 0 (moi muc bi bat) hay 1 (co muc song): hai ma do noi ve ket qua dot bien, ma luot moc hong
# thi chua co ket qua nao. Gia loi moc bang cach thay core.baseline trong tien trinh; khong chay dot bien that, khong cham ma san pham.
#   python3 tests/repo/core-baseline-check.py     ->  "core-baseline-check: a/b DAT", thoat 1 neu co HONG
import contextlib, io, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "mutation"))
os.environ.setdefault("TMPDIR", "/tmp")
import core  # noqa: E402

dat = hong = 0
def ca(ten, ok, ct=""):
    global dat, hong
    if ok: dat += 1; print("DAT ", ten)
    else: hong += 1; print("HONG", ten, ct)

class Buf(io.StringIO):
    def reconfigure(self, **k): pass

ran = []
orig_items = core.build_items
def chay(baseline_fn, kind="ts", ids=None):
    """core.main() voi baseline gia; muc dot bien KHONG duoc chay that (it.run thay bang ghi dau)."""
    ran.clear()
    items = orig_items()
    chon = [i for i in items if i.bo == kind][:1]
    for i in chon:
        i.run = lambda ctx, i=i: (ran.append(i.id), ("BI-BAT", ["gia"], ""))[1]
    core.build_items = lambda: items
    core.baseline = baseline_fn
    sys.argv = ["core.py", "--kind", kind, chon[0].id]
    buf = Buf()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(Buf()):
        try: rc = core.main()
        except SystemExit as e: rc = e.code if isinstance(e.code, int) else 1
        except Exception: rc = 1   # ngoai le khong bat: Python thoat 1 (nghia la 'co muc song' voi CI)
    return rc, buf.getvalue()

def nem(*a, **k): raise RuntimeError("moc gia: hong")
def thoat(*a, **k): sys.exit(1)

rc, out = chay(nem);                ca("moc nem ngoai le -> exit 2, khong chay dot bien", rc == 2 and not ran, f"rc={rc} ran={ran}")
ca("moc nem ngoai le -> in ly do co ten ngoai le", "RuntimeError" in out, out[-200:])
rc, out = chay(thoat);              ca("moc thoat som bang sys.exit(1) -> exit 2 (khong phai 1)", rc == 2 and not ran, f"rc={rc} ran={ran}")
rc, out = chay(lambda *a: (False, "do"));  ca("moc tra do -> exit 2", rc == 2 and not ran, f"rc={rc}")
rc, out = chay(lambda *a: (True, ""));     ca("moc xanh + muc bi bat -> exit 0 (doi chung: khong phai luc nao cung 2)", rc == 0 and len(ran) == 1, f"rc={rc} ran={ran}")
print(f"core-baseline-check: {dat}/{dat + hong} DAT")
sys.exit(1 if hong else 0)
