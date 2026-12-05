#!/usr/bin/env python3
"""Harness nho cho tests/repo/ipfs-isolation-check.sh (S1): go tung rao => check phai DO; khoi phuc => sha256 khop; check xanh lai.
Khong khoi dong dich vu, chay vai giay:   python3 tests/mutation/ipfs_isolation.py
Moi dot bien sua DUNG MOT tep (test.sh / backend.py) roi dua ve nguyen ban, doi chieu sha256."""
import hashlib, os, subprocess, sys, time
sys.stdout.reconfigure(line_buffering=True)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECK = os.path.join(ROOT, "tests/repo/ipfs-isolation-check.sh")
TESTSH, BACKEND = "scripts/test.sh", "tests/mutation/backend.py"

# (id, tep, nguyen van (phai khop DUNG 1 cho), thay bang, thong diep FAIL mong doi)
MUTS = [
    ("s1-mock-line", TESTSH, "RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000 IPFS_PROVIDER=mock PINATA_JWT=\"\n  start_svc t-go-mock",
     "RATE_LIMIT_PER_MIN=100000 AUTH_RATE_LIMIT_PER_MIN=5000\"\n  start_svc t-go-mock", "THIEU IPFS_PROVIDER=mock"),
    ("s1-pin-real-url", TESTSH, "PINATA_API_URL=http://127.0.0.1:4192 IPFS_GATEWAY", "PINATA_API_URL=https://api.pinata.cloud IPFS_GATEWAY", "t-go-pin phai la pinata"),
    ("s1-backendpy-mock", BACKEND, 'env["IPFS_PROVIDER"] = "mock"\n', "", "backend.py start() phai ep"),
]


def sha(p):
    return hashlib.sha256(open(os.path.join(ROOT, p), "rb").read()).hexdigest()


def run_check():
    r = subprocess.run(["bash", CHECK], capture_output=True, text=True)
    return r.returncode, r.stdout


def main():
    rc, out = run_check()
    print(f"moc: check {'XANH' if rc == 0 else 'DO'}")
    if rc != 0:
        print(out)
        return 2
    bad = 0
    T0 = time.time()
    for i, (mid, path, old, new, want) in enumerate(MUTS, 1):
        t_item = time.time()
        full = os.path.join(ROOT, path)
        before = sha(path)
        src = open(full, encoding="utf-8").read()
        if src.count(old) != 1:
            print(f"{mid:18} KHONG-AP-DUNG (nguyen van khop {src.count(old)} lan)")
            bad += 1
            continue
        try:
            open(full, "w", encoding="utf-8").write(src.replace(old, new))
            rc, out = run_check()
        finally:
            open(full, "w", encoding="utf-8").write(src)
        fails = [l.strip() for l in out.splitlines() if "FAIL" in l]
        caught = rc != 0 and (want is None or any(want in l for l in fails))
        restored = sha(path) == before
        bad += (not caught) or (not restored)
        print(f"{mid:18} {'BI-BAT' if caught else 'SONG-SOT'} sha {before[:12]} {'= khoi phuc' if restored else '!= LOI KHOI PHUC'}  {fails[0] if fails else ''}")
        print(f"[{i}/{len(MUTS)}] {mid} {'BI-BAT' if caught else 'SONG-SOT'} {time.time() - t_item:.0f}s -- uoc con ~{(time.time() - T0) / i * (len(MUTS) - i) / 60:.1f} phut")
    rc, _ = run_check()
    print(f"sau cung: check {'XANH' if rc == 0 else 'DO'}")
    bad += rc != 0
    print(f"{len(MUTS) - bad}/{len(MUTS)} dot bien bi bat")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
