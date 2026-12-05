#!/usr/bin/env python3
"""Dot bien cho pha 3 cua e2e-ui (TASK 90.6): go rao tren ma giao dien, chay doan test tuong ung, ky vong DO, roi KHOI PHUC.

  python3 tests/mutation/ui.py [u1 u2 u3 u4 u5]

Moi dot bien: ghi sha256 truoc, sao luu nguyen ban vao .run/agent/90-6-bak/, thay chuoi (phai khop DUNG 1 cho),
chay `PHASES=3 P3_SEGS=<doan> ./tests/e2e-ui/run.sh`, doc ca HONG, khoi phuc tu ban sao luu va doi chieu sha256
(khong dung git). Chay TUAN TU; run.sh dung cong co dinh 4180/4181/4182/4189.
"""
import hashlib, os, re, shutil, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BAK = os.path.join(ROOT, ".run/agent/90-6-bak")
FE = "frontend/src/pages/"
MUT = {
    # 92.8: u1/u2 cu (lap trang CSDL, chan khi lech count) da loi thoi: thu hoi lo nay la MOT giao dich va khong dung CSDL (spec F2).
    # Thay bang cac rao cua dac ta 92 moi: F1 (nut thu hoi lo chi root), tam ngung lo lay chi so tu CHUOI.
    "u1": dict(file=FE + "admin/CredentialsTab.tsx", segs="P7", expect=r"HONG P7\.1",
               old="                      {callerIsRoot && (\n                        <>\n                          {rootUnknown && (",
               new="                      {(callerIsRoot || true) && ( // MUTATION u1: admin thuong cung thay nut thu hoi lo\n                        <>\n                          {rootUnknown && (",
               why="admin thuong thay nut 'Ky va thu hoi ca lo' (F1)"),
    "u2": dict(file=FE + "admin/CredentialsTab.tsx", segs="P7", expect=r"HONG P7\.1",
               old="          const out = await view<unknown[]>(VIEW.getRootIndices, [hashArg(root)]);",
               new="          // MUTATION u2: chi so lay tu CSDL thay vi get_root_indices tren chuoi\n"
                   "          const dbLimit = 12; // dac ta 101: khong phu thuoc kich thuoc trang cu (100)\n"
                   "          const dbPage = await api.get<{ items: Array<{ merkle_root?: string; status_index?: number | null }> }>(`/admin/issuers/${encodeURIComponent(issuerAddr)}/credentials?limit=${dbLimit}&offset=0`);\n"
                   "          const out: unknown[] = [(dbPage.items ?? []).filter((x) => x.merkle_root === root && x.status_index != null).map((x) => String(x.status_index))];",
               why="tam ngung lo lay chi so tu CSDL (F1: khong phu thuoc CSDL)"),
    # Phase 2 (S7.10): nut 'Ky va thu hoi DID' chi cho root. Khong co doan P3_SEGS nen chay ca pha 2 (lau hon).
    "u5": dict(file=FE + "admin/IdentitiesTab.tsx", phase="2", segs="", expect=r"HONG S7\.10",
               old="              {callerIsRoot && (", new="              {(callerIsRoot || true) && ( // MUTATION u5: admin thuong thay nut thu hoi DID",
               why="admin thuong thay nut 'Ky va thu hoi DID' (F1)"),
    # 92.10: tra lai sau hanh dong (refresh) khong duoc xoa banner 'Da tam ngung ca lo' va o 'Go lai 8 ky tu'.
    # (P7.1 cua pha 3 KHONG bat duoc dot bien nay: da thu, ui=true vi visible() thay banner truoc khi tra lai xoa no.)
    "u7": dict(file=FE + "admin/CredentialsTab.tsx", phase="2", segs="", expect=r"HONG S7\.7",
               old='      if (!v?.refresh) { tx.reset(); setConfirmRoot(""); }',
               new='      { tx.reset(); setConfirmRoot(""); } // MUTATION: tra lai sau hanh dong cung xoa ket qua giao dich va o xac nhan',
               why="find.onSuccess luon reset ke ca khi tra lai sau hanh dong (banner S7.7 mat)"),
    # 92.11: P7.1 (admin thuong 'Tam ngung ca lo') phai do khi tra lai sau tx xoa banner 'Da tam ngung ca lo' (cho lan tra lai roi moi kiem).
    "u6": dict(file=FE + "admin/CredentialsTab.tsx", segs="P7", expect=r"HONG P7\.1",
               old='      if (!v?.refresh) { tx.reset(); setConfirmRoot(""); }',
               new='      { tx.reset(); setConfirmRoot(""); } // MUTATION u6: tra lai sau hanh dong cung xoa banner ket qua giao dich',
               why="find.onSuccess luon reset ke ca khi tra lai sau hanh dong (banner P7.1 mat)"),
    # 101.2: dot bien cho dac ta 101 (12 muc/trang). Chuoi `old` la MA SAU KHI fixer sua (chua co luc viet; kiem khop DUNG 1 cho khi chay,
    # khong khop thi bo qua va bao). Cac chuoi duoi day theo dac ta 101 (hang PAGE_SIZE tu lib/pageSize.ts, picked giu khi doi trang, cat cuc bo o Verify).
    # m1: hang kich thuoc trang ve 20 => P1.1/P4/P9.* do.
    "m1": dict(file="frontend/src/lib/pageSize.ts", segs="P1-ket,P9a", expect=r"HONG (P1\.1|P9\.1)",
               old="export const PAGE_SIZE = 12;", new="export const PAGE_SIZE = 20; // MUTATION m1",
               why="PAGE_SIZE ve 20"),
    # m2 (101.9: chuoi old cap nhat theo ma that, bien REVIEW_PAGE): khoi phuc xoa muc chon khi doi trang o ReviewPanel => P9.3 do.
    "m2": dict(file="frontend/src/components/ReviewPanel.tsx", segs="P9c", expect=r"HONG P9\.3",
               old="<Pager page={page} hasNext={list.data.length >= REVIEW_PAGE}\n            onPage={(p) => { setPage(p); }} />",
               new="<Pager page={page} hasNext={list.data.length >= REVIEW_PAGE}\n            onPage={(p) => { setPage(p); setPicked(new Set()); }} /> {/* MUTATION m2 */}",
               why="doi trang xoa muc da chon (ReviewPanel)"),
    # m3: bo cat cuc bo o Verify => P9.2 do (khong Pager, 15 muc cung luc).
    "m3": dict(file="frontend/src/pages/Verify.tsx", segs="P9b", expect=r"HONG P9\.2",
               old="vcs.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map(", new="vcs.map( /* MUTATION m3 */",
               why="bo slice o danh sach van bang cua Verify"),
    # 101.9: dot bien cho yeu cau bo sung (phep tham khao, dong Neo luc, bao cao may chu). Ky vong do lay tu mau chip that o trinh duyet.
    # n1: phep tham khao DAT lai xam => S4.14b do (pha 2, khong co loc doan nen chay ca pha 2).
    "n1": dict(file=FE + "Verify.tsx", phase="2", segs="", expect=r"HONG S4\.14b",
               old='      {c.passed === true ? <Badge tone="ok">Đạt</Badge>\n        : c.passed === null',
               new='      {c.passed === true ? <Badge tone={c.advisory ? "muted" : "ok"}>Đạt</Badge> /* MUTATION n1 */\n        : c.passed === null',
               why="phep tham khao dat lai chip xam"),
    # n2: phep tham khao 'Khong kiem duoc' lai vang => S5.14 do.
    "n2": dict(file=FE + "Verify.tsx", phase="2", segs="", expect=r"HONG S5\.14",
               old='<Badge tone={c.advisory ? "muted" : "warn"}>Không kiểm được</Badge>',
               new='<Badge tone="warn">Không kiểm được</Badge> /* MUTATION n2 */',
               why="phep tham khao khong kiem duoc lai chip vang"),
    # n3: bo dong 'Neo luc' => S4.15 do.
    "n3": dict(file=FE + "Verify.tsx", phase="2", segs="", expect=r"HONG S4\.15",
               old='{c.name === "Gốc Merkle do đúng đơn vị cấp neo" && c.passed === true && c.vcId\n',
               new='{false && c.name === "Gốc Merkle do đúng đơn vị cấp neo" && c.passed === true && c.vcId /* MUTATION n3 */\n',
               why="bo dong 'Neo luc'"),
    # n4: bao cao may chu tra lai chip xam 'Tham khao' cho phep tham khao => P9.7 do (pha 3, doan P9g).
    "n4": dict(file=FE + "Verify.tsx", segs="P9g", expect=r"HONG P9\.7",
               old='                    {c.passed ? (\n                      <Badge tone="ok">Đạt</Badge>\n                    ) : c.advisory ? (',
               new='                    {c.advisory ? <Badge tone="muted">Tham khảo</Badge> /* MUTATION n4 */ : c.passed ? (\n                      <Badge tone="ok">Đạt</Badge>\n                    ) : c.advisory ? (',
               why="bao cao may chu: phep tham khao dat tra lai chip xam 'Tham khao'"),
    # 113 (05/12/2026). v1: cap lo chi danh dau dong loi DAU TIEN (S2.7 phai do); v2: cong "chi hien noi dung khi xac thuc"
    # de lot truong hop chua kiem xong (ho ten lo ra trang khi chuoi hong: S5.1c phai do). (Ban v2 cu "dung san noi dung
    # trong <details> dong" la dot bien TUONG DUONG: <details> dong thi noi dung van khong hien, nen da bo.)
    "v1": dict(file=FE + "Issuer.tsx", phase="2", segs="", expect=r"HONG S2\.7",
               old="        probs.forEach((p, i) => {\n          if (p === null) return;",
               new="        probs.slice(0, probs.findIndex((x) => x !== null) + 1).forEach((p, i) => { // MUTATION v1\n          if (p === null) return;",
               why="cap lo chi danh dau dong loi dau tien"),
    "v2": dict(file=FE + "Verify.tsx", phase="2", segs="", expect=r"HONG S5\.1c",
               old="  if (authentic !== true) {\n    return (\n      <div className=\"mt-3\">",
               new="  if (authentic === false) { // MUTATION v2: chua kiem xong (null) van hien noi dung\n    return (\n      <div className=\"mt-3\">",
               why="noi dung hien ca khi chua kiem xong don vi cap (chuoi khong tra loi)"),
    # 116 (A1/A2). w1: go viec hien ten don vi o Verify.tsx (S4.17 phai do); w2: go muc "Nguoi xuat trinh" (S4.18 phai do).
    "w1": dict(file=FE + "Verify.tsx", phase="2", segs="", expect=r"HONG S4\.17",
               old="                {issuerName && (", new="                {false && issuerName && ( // MUTATION w1: khong hien ten don vi",
               why="trang xac minh khong hien ten/ma don vi cap da doi chieu chung thu phe duyet"),
    "w2": dict(file=FE + "Verify.tsx", phase="2", segs="", expect=r"HONG S4\.18",
               old="  const presenter = client && (", new="  const presenter = false && client && ( // MUTATION w2: bo muc Nguoi xuat trinh",
               why="trang xac minh khong con muc 'Nguoi xuat trinh' (S4.18 do; S4.16, S5.1d cung do)"),
    # 117 (trang xac minh theo the van bang; chuoi `old` theo ma moi: CheckRow/CheckList/ClientResult).
    # x1: go gop (mergeChecks): phep don vi cap lap theo tung van bang, khong con "(ap cho N van bang)" => S4.21 do (lien ket 2 van bang cung don vi).
    "x1": dict(file=FE + "Verify.tsx", phase="2", segs="", expect=r"HONG S4\.21",
               old='client ? groupByScopeKey(mergeChecks(client.checks, "issuer")) : []',
               new='client ? groupByScopeKey(client.checks.filter((c) => c.scope === "issuer").map((c) => ({ check: c, vcIds: c.vcId !== undefined ? [c.vcId] : [], merged: false }))) : [] /* MUTATION x1: khong gop, lap theo tung van bang */',
               why="phep don vi cap lap theo tung van bang (khong gop 'ap cho N van bang')"),
    # x2: go badge trang thai o the van bang => S4.20 (badge 'Hop le'), S6.2a/S6.2b (badge 'Da bi thu hoi') do.
    "x2": dict(file=FE + "Verify.tsx", phase="2", segs="", expect=r"HONG S(4\.20|6\.2a)",
               old='{st && <Badge tone={st.state === "valid" ? "ok" : st.state === "unknown" ? "muted" : "bad"}>{st.label}</Badge>}',
               new='{false && st && <Badge tone={st.state === "valid" ? "ok" : st.state === "unknown" ? "muted" : "bad"}>{st.label}</Badge>} {/* MUTATION x2: bo badge trang thai */}',
               why="the van bang khong con badge trang thai"),
    "u3": dict(file=FE + "Holder.tsx", segs="P3", expect=r"HONG P3\.1",
               old="const t = setInterval(() => { if (!document.hidden) void sync(); }, SYNC_EVERY_MS);",
               new="const t = setInterval(() => { void sync(); }, SYNC_EVERY_MS); // MUTATION u3",
               why="chu ky dong bo khong kiem document.hidden"),
    "u4": dict(file=FE + "Holder.tsx", segs="P2", expect=r"HONG P2\.1",
               old="        if (!plain) {\n          try {\n            const o = await openRecord(r, wallet);",
               new="        if (false as boolean) { // MUTATION u4: khong giai ma van bang o trang khac\n          try {\n            const o = await openRecord(r, wallet);",
               why="chia se khong giai ma theo yeu cau van bang o trang khac"),
}

def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

def run(name):
    m = MUT[name]; path = os.path.join(ROOT, m["file"] if m["file"].startswith("frontend/") else m["file"]); os.makedirs(BAK, exist_ok=True)
    bak = os.path.join(BAK, f"{name}-" + os.path.basename(path))
    shutil.copy2(path, bak); before = sha(path)
    src = open(path, encoding="utf-8").read()
    if src.count(m["old"]) != 1:
        print(f"{name}: KHONG KHOP DUNG 1 CHO ({src.count(m['old'])}); bo qua"); return None
    log = os.path.join(ROOT, f".run/agent/90-6-mut-{name}.log")
    try:
        open(path, "w", encoding="utf-8").write(src.replace(m["old"], m["new"], 1))
        mutated = sha(path)
        env = dict(os.environ, PHASES=m.get("phase", "3"), P3_SEGS=m["segs"])
        p = subprocess.run(["./tests/e2e-ui/run.sh"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
        out = p.stdout + p.stderr
        open(log, "w").write(out)
        hong = [l[:420] for l in out.splitlines() if l.startswith("HONG")]
        red = p.returncode != 0 and any(re.search(m["expect"], l) for l in hong)
    finally:
        shutil.copy2(bak, path)
    after = sha(path)
    print(f"{name} ({m['why']}): exit={p.returncode} DO={'CO' if red else 'KHONG'} sha_truoc={before[:16]} sha_dotbien={mutated[:16]} sha_sau={after[:16]} khop={after == before}")
    for l in hong: print("   ", l)
    return red and after == before

if __name__ == "__main__":
    names = sys.argv[1:] or list(MUT)
    res = {n: run(n) for n in names}
    print(res)
    sys.exit(0 if all(res.values()) else 1)
