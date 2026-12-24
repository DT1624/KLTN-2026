#!/usr/bin/env python3
"""Harness nho cho tests/repo/ipfs-isolation-check.sh (S1): go tung rao => check phai DO; khoi phuc => sha256 khop; check xanh lai.
Khong khoi dong dich vu, chay vai giay:   python3 tests/mutation/ipfs_isolation.py
Moi dot bien sua DUNG MOT tep (test.sh / backend.py) roi dua ve nguyen ban, doi chieu sha256."""
import hashlib, os, subprocess, sys, time
import _guard
sys.stdout.reconfigure(line_buffering=True)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECK = os.path.join(ROOT, "tests/repo/ipfs-isolation-check.sh")
TESTSH, BACKEND = "scripts/test.sh", "tests/mutation/engine/backend.py"

# (id, tep, nguyen van (phai khop DUNG 1 cho), thay bang, thong diep FAIL mong doi)
MUTS = [
    # scripts/test.sh: moi profile api co mot dong `PF_ENV=...` (profile_conf); dong strict-fake bo IPFS_PROVIDER=mock + PINATA_JWT= => check DO
    ("s1-mock-line", TESTSH, 'CHAIN_FULLNODE=http://localhost:4099/v1 IPFS_PROVIDER=mock PINATA_JWT="',
     'CHAIN_FULLNODE=http://localhost:4099/v1"', "THIEU IPFS_PROVIDER=mock"),
    ("s1-pin-real-url", TESTSH, "PINATA_API_URL=http://127.0.0.1:4192 IPFS_GATEWAY", "PINATA_API_URL=https://api.pinata.cloud IPFS_GATEWAY", "PF_ENV pinata phai la"),
    ("s1-backendpy-mock", BACKEND, 'env["IPFS_PROVIDER"] = "mock"\n', "", "backend.py start() phai ep"),
]


def sha(p):
    return hashlib.sha256(open(os.path.join(ROOT, p), "rb").read()).hexdigest()


def run_check():
    r = subprocess.run(["bash", CHECK], capture_output=True, text=True)
    return r.returncode, r.stdout


def main():
    if "--kiem-mau" in sys.argv[1:]:
        return _guard.kiem_mau("ipfs_isolation", [(m[0], os.path.join(ROOT, m[1]), [(m[2], m[3])]) for m in MUTS])
    _guard.startup()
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
        src, why = _guard.mutated_text(full, [(old, new)])
        if why:
            print(f"{mid:18} KHONG-AP-DUNG ({why})")
            bad += 1
            continue
        with _guard.mutate("ipfs_isolation", full, src.encode("utf-8")):
            rc, out = run_check()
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
