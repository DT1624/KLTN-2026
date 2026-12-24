"""Chot khoi phuc chung cho tests/mutation/*.py (TASK 136.1).
Sau su co: phien bi giet giua dot bien -> khoi `finally` khong chay -> tep nguon con ban dot bien.
Co che: truoc khi ghi dot bien vao tep nguon that -> ghi ban goc + tep danh dau JSON (duong dan, sha256 goc, sha256 dot bien, pid, thoi diem)
vao .run/agent/mut-guard/<script>/ (ghi nguyen tu: tep tam + rename); khoi phuc xong thi xoa danh dau.
Khoi dong BAT KY script nao: startup() quet moi danh dau sot (SIGKILL khong bat duoc):
  sha hien tai == sha dot bien -> khoi phuc tu ban goc, kiem == goc;  == goc -> chi xoa danh dau;
  khac ca hai (nguoi khac da sua tay) -> KHONG ghi de, canh bao, exit 3.
SIGTERM/SIGHUP/SIGINT: khoi phuc tep dang dot bien roi thoat 143/130. Co --recover-only: chi lam buoc quet roi thoat.
Co --kiem-mau (kiem_mau): chi kiem moi mau con ap duoc vao ma nguon hien tai, khong sua tep, khong CSDL; scripts/test.sh --quick chay."""
import contextlib, hashlib, json, os, signal, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUARD = os.path.join(ROOT, ".run", "agent", "mut-guard")
_ACTIVE = []


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def _sha_file(p):
    with open(p, "rb") as f:
        return sha_bytes(f.read())


def _atomic_write(path, data, mode_from=None):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, f".{os.path.basename(path)}.mutguard.{os.getpid()}.tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    if mode_from and os.path.exists(mode_from):
        os.chmod(tmp, os.stat(mode_from).st_mode & 0o7777)
    os.replace(tmp, path)


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def mutated_text(path, subs):
    """Ap TUAN TU cac cap (nguyen van, thay bang) vao noi dung tep (khong ghi). Moi nguyen van phai xuat hien DUNG 1 lan
    trong ban da ap cac cap truoc. Tra ve (noi dung moi, None) hoac (None, ly do). Ca luot dot bien that lan --kiem-mau deu qua day."""
    try:
        with open(path, "rb") as f:
            s = f.read().decode("utf-8")
    except OSError as e:
        return None, f"khong doc duoc tep: {e.strerror}"
    for i, (old, new) in enumerate(subs, 1):
        n = s.count(old)
        if n != 1:
            return None, f"mau {i}/{len(subs)} xuat hien {n} lan (can 1): {old[:160]!r}"
        s = s.replace(old, new)
    return s, None


def kiem_mau(script, items):
    """--kiem-mau: items = [(id, duong dan, [(nguyen van, thay bang), ...])], luon TAT CA muc (bo qua ten muc va MUT_SHARD).
    In tung muc lech; tra ve ma thoat: 0 = moi mau con ap duoc, 1 = co muc lech hoac khong co muc nao."""
    lech = 0
    for mid, path, subs in items:
        _, why = mutated_text(path, subs)
        if why:
            lech += 1
            print(f"LỆCH {script} {mid} ({os.path.relpath(path, ROOT)}): {why}")
    print(f"{script}: {len(items) - lech}/{len(items)} mau dot bien con ap duoc")
    return 1 if lech or not items else 0


class Mutation:
    def __init__(self, script, path, new_bytes):
        self.path = os.path.abspath(path)
        rel = os.path.relpath(self.path, ROOT) if self.path.startswith(ROOT + os.sep) else self.path.lstrip("/")
        self.enc = rel.replace("/", "__")
        self.dir = os.path.join(GUARD, script)
        self.orig_file = os.path.join(self.dir, self.enc)
        self.marker = os.path.join(self.dir, self.enc + ".json")
        self.new = new_bytes
        with open(self.path, "rb") as f:
            self.orig = f.read()
        self.sha_orig = sha_bytes(self.orig)
        self.sha_mut = sha_bytes(new_bytes)
        self.active = False

    def apply(self):
        _atomic_write(self.orig_file, self.orig)
        _atomic_write(self.marker, json.dumps({
            "source": self.path, "orig_file": self.orig_file, "sha256_orig": self.sha_orig, "sha256_mut": self.sha_mut,
            "pid": os.getpid(), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, indent=1).encode())
        self.active = True
        _ACTIVE.append(self)
        _atomic_write(self.path, self.new, mode_from=self.path)

    def restore(self):
        """Idempotent. Tra ve True neu sha256 sau khoi phuc == goc."""
        if not self.active:
            return True
        _atomic_write(self.path, self.orig, mode_from=self.path)
        ok = _sha_file(self.path) == self.sha_orig
        if ok:
            for p in (self.marker, self.orig_file):
                with contextlib.suppress(FileNotFoundError):
                    os.remove(p)
            self.active = False
            if self in _ACTIVE:
                _ACTIVE.remove(self)
        else:
            print(f"!! KHONG khoi phuc duoc {self.path}: giu danh dau {self.marker}", file=sys.stderr)
        return ok


@contextlib.contextmanager
def mutate(script, path, new_bytes):
    """with mutate("frontend", path, bytes) as m: ... ; thoat khoi with (ke ca ngoai le/SystemExit) la khoi phuc; m.ok = sha == goc."""
    m = Mutation(script, path, new_bytes)
    m.ok = None
    try:
        m.apply()
        yield m
    finally:
        m.ok = m.restore() if m.active else (_sha_file(m.path) == m.sha_orig)


def _on_signal(signum, _frame):
    for m in list(_ACTIVE):
        m.restore()
    code = 130 if signum == signal.SIGINT else 143
    print(f"\n[mut-guard] nhan {signal.Signals(signum).name}: da khoi phuc tep dot bien, thoat {code}", file=sys.stderr, flush=True)
    raise SystemExit(code)


def install_signals():
    for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(s, _on_signal)


def recover_leftovers():
    """Tra ve 0 (sach / da khoi phuc) hoac 3 (co tep bi sua tay: khong ghi de)."""
    if not os.path.isdir(GUARD):
        return 0
    rc = 0
    for sd in sorted(os.listdir(GUARD)):
        d = os.path.join(GUARD, sd)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".json"):
                continue
            mp = os.path.join(d, fn)
            try:
                mk = json.load(open(mp))
                src, of = mk["source"], mk["orig_file"]
                s_orig, s_mut, pid = mk["sha256_orig"], mk["sha256_mut"], int(mk.get("pid", 0))
            except Exception as e:
                print(f"CANH BAO dau danh dau hong {mp}: {e} -- KHONG xu ly, exit 3", file=sys.stderr)
                rc = 3
                continue
            if pid and pid != os.getpid() and _pid_alive(pid):
                print(f"[mut-guard] bo qua {src}: tien trinh {pid} dang chay dot bien (khong chay song song cac bo dot bien)")
                continue
            try:
                cur = _sha_file(src)
            except FileNotFoundError:
                cur = None
            if cur == s_orig:
                for p in (mp, of):
                    with contextlib.suppress(FileNotFoundError):
                        os.remove(p)
                print(f"[mut-guard] tep da o ban goc, xoa danh dau sot: {src}")
            elif cur == s_mut:
                try:
                    data = open(of, "rb").read()
                except FileNotFoundError:
                    print(f"CANH BAO: thieu ban goc {of}, khong khoi phuc duoc {src}; exit 3", file=sys.stderr)
                    rc = 3
                    continue
                if sha_bytes(data) != s_orig:
                    print(f"CANH BAO: ban goc {of} khong khop sha256 da ghi; khong ghi de {src}; exit 3", file=sys.stderr)
                    rc = 3
                    continue
                _atomic_write(src, data, mode_from=src)
                if _sha_file(src) != s_orig:
                    print(f"CANH BAO: khoi phuc {src} khong khop sha256 goc; exit 3", file=sys.stderr)
                    rc = 3
                    continue
                for p in (mp, of):
                    with contextlib.suppress(FileNotFoundError):
                        os.remove(p)
                print(f"KHOI PHUC dot bien sot: {src} (sha256 {s_orig[:16]} khop goc)")
            else:
                print(f"CANH BAO: {src} khac CA ban goc ({s_orig[:12]}) lan ban dot bien ({s_mut[:12]}), hien {str(cur)[:12]}: "
                      f"co nguoi da sua tay. KHONG ghi de. Ban goc o {of}; xu ly tay roi xoa {mp}. exit 3", file=sys.stderr)
                rc = 3
    return rc


def startup():
    """Goi dau moi script: --recover-only (bi go khoi argv), quet danh dau sot (exit 3 neu xung dot), cai bat tin hieu."""
    only = "--recover-only" in sys.argv
    if only:
        sys.argv.remove("--recover-only")
    rc = recover_leftovers()
    if rc:
        sys.exit(rc)
    if only:
        print("[mut-guard] --recover-only: xong")
        sys.exit(0)
    install_signals()


def run_group(cmd, timeout=None, **kw):
    """subprocess.run(capture_output, text) nhung chay trong nhom tien trinh rieng; khi bi ngat (SystemExit tu tin hieu, timeout, ngoai le)
    gui SIGTERM ca nhom (de run.sh/trap don dich vu, cong), sau 30 s moi SIGKILL. Tra ve CompletedProcess."""
    import subprocess
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True, **kw)
    try:
        out, err = p.communicate(timeout=timeout)
    except BaseException:
        for sig, wait in ((signal.SIGTERM, 30), (signal.SIGKILL, 5)):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, sig)
            try:
                p.wait(wait)
                break
            except subprocess.TimeoutExpired:
                continue
        raise
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)
