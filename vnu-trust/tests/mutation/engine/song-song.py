#!/usr/bin/env python3
"""Chay dot bien SONG SONG theo phan (shard): N ban sao cay NGOAI repo, moi ban mot dai cong + mot CSDL rieng.

    python3 tests/mutation/song-song.py N backend  [id ...]     # hoac: tests/mutation/song-song.sh N backend [id ...]
    python3 tests/mutation/song-song.py N frontend [id ...]     # frontend.py: tsx thuan, khong cong/CSDL
    (khong ghi id => chay het muc cua script; id chia vong tron cho N phan)

Moi phan i (0..N-1):
  - ban sao  $MUT_SHARD_BASE/mut-shard-<i>/vnu-trust  (mac dinh MUT_SHARD_BASE=~/KLTN-wt; sao chep bang Python, bo .git .run bin build;
    node_modules la symlink nen giu nguyen). KHONG dung git worktree (khong co thay doi chua commit) va KHONG docker compose tu ban sao
    (bai hoc #37/#39): dung container vnu_trust_postgres co san.
  - CSDL  vnu_trust_mut_s<i>   (MUT_DB), cong = cong goc + 100*(i+1) (MUT_PORT_OFFSET): 4111/4113/4196/4199/4292 cho phan 0...
  - _guard cua ban sao tu khoi phuc (.run/agent/mut-guard rieng cua ban sao). Neu cay GOC dang bi mot lan chay khac sua tam mot tep
    (co danh dau trong .run/agent/mut-guard cua cay goc), tep goc cua danh dau do duoc dung thay cho ban dang bi sua (chi DOC cay goc).
Canh RAM (MemAvailable moi 5 s, ghi free -m vao ram.log): < 800 MB => SIGSTOP phan co chi so lon nhat dang chay (con >= 1 phan chay);
  van < 800 MB khi chi con 1 phan => dung het, bao. >= 1300 MB => SIGCONT. Phan moi chi duoc bat khi MemAvailable >= 1500 MB.
Ket thuc / Ctrl-C / loi: SIGTERM nhom tien trinh tung phan (script tu khoi phuc), xoa CSDL phan, xoa ban sao (giu lai neu con danh dau _guard).
Ket qua gop: <log-dir>/song-song-<script>-gop.txt.  Log: <log-dir> = $MUT_LOG_DIR hoac <cay>/.run/test-logs/<ngay>.
"""
import datetime, os, re, shutil, signal, subprocess, sys, threading, time, json

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
BASE = os.path.expanduser(os.environ.get("MUT_SHARD_BASE", "~/KLTN-wt"))
LOW, HIGH, START_MIN = 800, 1300, 1500
SKIP = {".git", ".run", "bin", "build", "__pycache__", ".aptos", ".movement", "out", "dist"}
PORT_STEP = 100


def meminfo():
    d = {}
    for l in open("/proc/meminfo"):
        k, v = l.split(":")
        d[k] = int(v.split()[0]) // 1024
    return d


def avail():
    return meminfo()["MemAvailable"]


def pg_ok():
    return subprocess.run(["docker", "exec", "vnu_trust_postgres", "pg_isready", "-h", "127.0.0.1", "-U", "vnu_trust"],
                          capture_output=True).returncode == 0


def psql(sql):
    subprocess.run(["docker", "exec", "-i", "vnu_trust_postgres", "psql", "-q", "-U", "vnu_trust", "-d", "postgres", "-c", sql],
                   capture_output=True)


def listening():
    out = subprocess.run(["ss", "-ltn"], capture_output=True, text=True).stdout
    return {int(m.group(1)) for m in re.finditer(r":(\d+)\s", out)}


def copy_tree(dst):
    def ignore(d, names):
        return [n for n in names if n in SKIP or n.endswith(".trace")]
    if os.path.exists(os.path.dirname(dst)):
        sys.exit(f"{os.path.dirname(dst)} da ton tai (phan cu chua don?): khong ghi de. Xoa tay sau khi kiem khong con danh dau _guard.")
    os.makedirs(dst)
    shutil.copytree(SRC, dst, symlinks=True, ignore=ignore, dirs_exist_ok=True)
    # tep goc cua cac danh dau dang hieu luc o cay GOC (chi doc)
    gd = os.path.join(SRC, ".run", "agent", "mut-guard")
    n = 0
    if os.path.isdir(gd):
        for sd in os.listdir(gd):
            for fn in os.listdir(os.path.join(gd, sd)):
                if not fn.endswith(".json"):
                    continue
                try:
                    m = json.load(open(os.path.join(gd, sd, fn)))
                except Exception:
                    continue
                if m["source"].startswith(SRC + os.sep) and os.path.exists(m["orig_file"]):
                    target = os.path.join(dst, os.path.relpath(m["source"], SRC))
                    data = open(m["orig_file"], "rb").read()
                    import hashlib
                    assert hashlib.sha256(data).hexdigest() == m["sha256_orig"], "tep goc cua danh dau lech sha"
                    open(target, "wb").write(data)
                    n += 1
    return n


def main():
    if len(sys.argv) < 3 or not sys.argv[1].isdigit() or sys.argv[2] not in ("backend", "frontend"):
        sys.exit(__doc__)
    N, script, ids = int(sys.argv[1]), sys.argv[2], sys.argv[3:]
    logdir = os.environ.get("MUT_LOG_DIR") or os.path.join(SRC, ".run", "test-logs", datetime.date.today().isoformat())
    os.makedirs(logdir, exist_ok=True)
    tag = f"song-song-{script}"
    if not pg_ok():
        sys.exit("Postgres (vnu_trust_postgres) chua san sang: bat tu cay chinh, khong tu ban sao.")
    busy = listening()
    if script == "backend":
        for i in range(N):
            for p in (4011, 4013, 4096, 4099, 4192):
                if p + PORT_STEP * (i + 1) in busy:
                    sys.exit(f"cong {p + PORT_STEP * (i + 1)} (phan {i}) dang bi dung")
    dirs = [os.path.join(BASE, f"mut-shard-{i}", "vnu-trust") for i in range(N)]
    dbs = [f"vnu_trust_mut_s{i}" for i in range(N)]
    procs, stopped, logs = {}, set(), {}
    state = {"abort": None, "min_avail": 10 ** 9, "pauses": 0}
    t_wall = time.time()
    ram = open(os.path.join(logdir, f"{tag}-ram.log"), "w")

    def term_all(sig=signal.SIGTERM):
        for i, p in procs.items():
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGCONT)
                    os.killpg(p.pid, sig)
                except ProcessLookupError:
                    pass

    def on_sig(signum, _f):
        state["abort"] = state["abort"] or f"tin hieu {signum}"
        term_all()
    signal.signal(signal.SIGINT, on_sig)
    signal.signal(signal.SIGTERM, on_sig)

    stop_mon = threading.Event()

    def monitor():
        while not stop_mon.is_set():
            mi = meminfo()
            a = mi["MemAvailable"]
            state["min_avail"] = min(state["min_avail"], a)
            running = [i for i, p in procs.items() if p.poll() is None]
            ram.write(f"{time.strftime('%H:%M:%S')} total={mi['MemTotal']} avail={a} used={mi['MemTotal'] - mi['MemFree'] - mi.get('Buffers', 0) - mi.get('Cached', 0)} "
                      f"swapused={mi['SwapTotal'] - mi['SwapFree']} shards_running={len(running)} stopped={sorted(stopped)}\n")
            ram.flush()
            live = [i for i in running if i not in stopped]
            if a < LOW:
                if len(live) > 1:
                    v = max(live)
                    os.killpg(procs[v].pid, signal.SIGSTOP)
                    stopped.add(v)
                    state["pauses"] += 1
                    ram.write(f"  !! MemAvailable {a} < {LOW}: TAM DUNG phan {v}\n")
                elif live:
                    state["abort"] = f"MemAvailable {a} MB < {LOW} khi chi con 1 phan chay"
                    ram.write(f"  !! {state['abort']}: DUNG HET\n")
                    term_all()
            elif a >= HIGH and stopped:
                v = min(stopped)
                os.killpg(procs[v].pid, signal.SIGCONT)
                stopped.discard(v)
                ram.write(f"  .. MemAvailable {a}: TIEP TUC phan {v}\n")
            ram.flush()
            stop_mon.wait(5)

    try:
        fixed = 0
        for i in range(N):
            fixed += copy_tree(dirs[i])
        print(f"da tao {N} ban sao ({fixed} tep goc cua danh dau cay goc da thay vao)", flush=True)
        # danh sach muc: lay tu ban sao 0 (script --list chay _guard.startup => khong duoc chay o cay goc)
        if not ids:
            r = subprocess.run(["python3", "-B", f"tests/mutation/engine/{script}.py", "--list"], cwd=dirs[0], capture_output=True, text=True,
                               env={k: v for k, v in os.environ.items() if k != "MUT_SHARD"})
            ids = [l.strip() for l in r.stdout.splitlines() if l.strip()]
            if r.returncode or not ids:
                sys.exit(f"khong liet ke duoc muc: {r.stderr[-300:]}")
        N = min(N, len(ids))
        parts = [ids[i::N] for i in range(N)]
        print(f"{len(ids)} muc chia {N} phan: " + " ".join(str(len(p)) for p in parts), flush=True)
        mon = threading.Thread(target=monitor, daemon=True)
        mon.start()
        for i in range(N):
            for _ in range(60):   # cho RAM truoc khi bat phan moi
                if state["abort"] or avail() >= START_MIN or i == 0:
                    break
                time.sleep(2)
            else:
                state["abort"] = f"MemAvailable {avail()} MB < {START_MIN}: khong bat them phan {i}"
            if state["abort"]:
                break
            logs[i] = os.path.join(logdir, f"{tag}-s{i}.log")
            env = dict(os.environ, MUT_DB=dbs[i], MUT_PORT_OFFSET=str(PORT_STEP * (i + 1)), MUT_NO_COMPOSE="1")
            env.pop("MUT_SHARD", None)
            env.setdefault("GOFLAGS", "-mod=mod")
            procs[i] = subprocess.Popen(["python3", "-B", f"tests/mutation/engine/{script}.py", *parts[i]], cwd=dirs[i], env=env,
                                        stdout=open(logs[i], "w"), stderr=subprocess.STDOUT, start_new_session=True)
            print(f"phan {i}: {len(parts[i])} muc, DB {dbs[i]}, offset +{PORT_STEP * (i + 1)}, log {logs[i]}", flush=True)
            time.sleep(8)
        for p in procs.values():
            p.wait()
    finally:
        state["abort"] = state["abort"] or None
        term_all()
        for p in procs.values():
            try:
                p.wait(90)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
        stop_mon.set()
        for d in dbs:
            psql(f"DROP DATABASE IF EXISTS {d} WITH (FORCE)")
        kept = []
        for d in dirs:
            if not os.path.exists(os.path.dirname(d)):
                continue
            gd = os.path.join(d, ".run", "agent", "mut-guard")
            left = [f for _, _, fs in os.walk(gd) for f in fs if f.endswith(".json")] if os.path.isdir(gd) else []
            if left:
                kept.append(d)
            else:
                shutil.rmtree(os.path.dirname(d), ignore_errors=True)
        wall = time.time() - t_wall
        ram.write(f"min MemAvailable = {state['min_avail']} MB\n")
        ram.close()

    # ---- gop ket qua ----
    good = {"backend": {"BI-BAT"}, "frontend": {"DO"}}[script]
    rx = [re.compile(r"^\[\d+/\d+\] (\S+)\s+(BI-BAT|SONG-SOT|KHONG-[A-Z-]+)\b"),
          re.compile(r"^\[\d+/\d+\] (\S+) (DO|LOI-CHAY|SONG-SOT/LOI)\s+\d+s")]
    verdict = {}
    for i, lg in logs.items():
        for l in open(lg, encoding="utf-8", errors="replace"):
            for r in rx:
                m = r.match(l)
                if m:
                    verdict[m.group(1)] = (m.group(2), i)
    rows = [f"{m:48} {verdict.get(m, ('CHUA-CO-KET-QUA', -1))[0]:16} phan {verdict.get(m, ('', -1))[1]}" for m in ids]
    cnt = {}
    for m in ids:
        v = verdict.get(m, ("CHUA-CO-KET-QUA",))[0]
        cnt[v] = cnt.get(v, 0) + 1
    rc = {i: p.returncode for i, p in procs.items()}
    out = rows + ["", f"tong: {cnt}", f"ma thoat tung phan: {rc}", f"thoi gian tuong: {wall:.0f} s", f"RAM thap nhat MemAvailable: {state['min_avail']} MB, so lan tam dung: {state['pauses']}",
                  f"abort: {state['abort']}", f"ban sao con lai (con danh dau _guard): {kept}"]
    open(os.path.join(logdir, f"{tag}-gop.txt"), "w").write("\n".join(out) + "\n")
    print("\n".join(out))
    allgood = all(verdict.get(m, ("",))[0] in good for m in ids) and all(c == 0 for c in rc.values()) and not state["abort"]
    return 0 if allgood else 1


if __name__ == "__main__":
    sys.exit(main())
