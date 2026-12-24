#!/usr/bin/env python3
# Chia manh dot bien trong CI (_dot-bien.yml + core.py --shard): hop cac manh phai DUNG BANG toan bo muc, khong trung, khong sot;
# so manh khai trong matrix phai khop /n cua lenh (lech thi mot phan muc khong bao gio chay ma CI van xanh).
#   python3 tests/repo/mutation-shard-check.py
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "mutation"))
import core  # noqa: E402
dat = hong = 0
def ca(ten, ok, ct=""):
    global dat, hong
    if ok: dat += 1; print("DAT ", ten)
    else: hong += 1; print("HONG", ten, ct)
items = core.build_items()
def chon(*a): return [i.id for i in core.select(items, core.parse(list(a)))]
for k in core.KINDS:
    full = chon("--all", "--kind", k)
    for n in (1, 3, 4):
        parts = [chon("--all", "--kind", k, "--shard", f"{i}/{n}") for i in range(1, n + 1)]
        ca(f"{k} chia {n}: hop cac manh = du {len(full)} muc, khong trung", sorted(sum(parts, [])) == sorted(full) and len(full) > 0, [len(p) for p in parts])
for bad in ("0/4", "5/4", "4", "a/b", ""):
    try: core.parse(["--shard", bad]); ca(f"tu choi --shard {bad!r}", False)
    except SystemExit as e: ca(f"tu choi --shard {bad!r}", bool(e.code))
wf = open(os.path.join(HERE, "..", "..", "..", ".github", "workflows", "_dot-bien.yml"), encoding="utf-8").read()
jobs = re.split(r"\n  (?=dot-bien-)", wf)[1:]
for k in core.KINDS:
    j = next(x for x in jobs if x.startswith(f"dot-bien-{k}:"))
    m = re.search(r"\n        manh: \[([\d, ]+)\]", j)
    runs = re.findall(r"core\.py --[^\n]*--kind " + k + r"[^\n]*", j)
    if m:
        ds = [int(x) for x in m[1].split(",")]
        ca(f"{k}: matrix 1..{len(ds)} khop --shard /n o ca hai lenh", ds == list(range(1, len(ds) + 1)) and len(runs) == 2 and all(r.endswith(f"--shard ${{{{ matrix.manh }}}}/{len(ds)}") for r in runs), runs)
    else:
        ca(f"{k}: khong chia manh thi khong truyen --shard", len(runs) == 2 and not any("--shard" in r for r in runs), runs)
print(f"mutation-shard-check: {dat}/{dat + hong} DAT")
sys.exit(1 if hong else 0)
