#!/usr/bin/env python3
"""Dot bien cho pha 3 cua e2e-ui (TASK 90.6): go rao tren ma giao dien, chay doan test tuong ung, ky vong DO, roi KHOI PHUC.

  python3 tests/mutation/ui.py [u1 u2 u3 u4 u5]   (MUT_SHARD=i/n de chia manh cho CI)

Moi dot bien: ghi sha256 truoc, sao luu nguyen ban vao .run/agent/mut-guard/ui/ (_guard.py: danh dau + khoi phuc khi bi giet), thay chuoi (phai khop DUNG 1 cho),
chay `PHASES=3 P3_SEGS=<doan> ./tests/e2e-ui/run.sh`, doc ca HONG, khoi phuc tu ban sao luu va doi chieu sha256
(khong dung git). Bo loc doan: phase3.mjs tu keo theo doan tien quyet (bang DEPS) va in "P3_SEGS: ... thuc chay=[...]"; moi gia tri segs duoc kiem 0 HONG tren ma goc (TASK 136.5). Chay TUAN TU; run.sh dung cong co dinh 4180/4181/4182/4189.
"""
import hashlib, os, re, shutil, subprocess, sys, time
import _guard
sys.stdout.reconfigure(line_buffering=True)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FE = "frontend/src/pages/"
MUT = {
    # 07/12/2026: old cua u2 doi thut le 10 -> 6 khoang trang (CredentialsTab doi sang ma ly do, doan tam ngung lo lui mot cap); noi dung khong doi.
    # 92.8: u1/u2 cu (lap trang CSDL, chan khi lech count) da loi thoi: thu hoi lo nay la MOT giao dich va khong dung CSDL (spec F2).
    # Thay bang cac rao cua dac ta 92 moi: F1 (nut thu hoi lo chi root), tam ngung lo lay chi so tu CHUOI.
    "u1": dict(file=FE + "admin/CredentialsTab.tsx", segs="P7", expect=r"HONG P7\.1",
               old="                      {callerIsRoot && (\n                        <>\n                          {rootUnknown && (",
               new="                      {(callerIsRoot || true) && ( // MUTATION u1: admin thuong cung thay nut thu hoi lo\n                        <>\n                          {rootUnknown && (",
               why="admin thuong thay nut 'Ky va thu hoi ca lo' (F1)"),
    "u2": dict(file=FE + "admin/CredentialsTab.tsx", segs="P7", expect=r"HONG P7\.1",
               old="      const out = await view<unknown[]>(VIEW.getRootIndices, [hashArg(root)]);",
               new="      // MUTATION u2: chi so lay tu CSDL thay vi get_root_indices tren chuoi\n"
                   "      const dbLimit = 12; // dac ta 101: khong phu thuoc kich thuoc trang cu (100)\n"
                   "      const dbPage = await api.get<{ items: Array<{ merkle_root?: string; status_index?: number | null }> }>(`/admin/issuers/${encodeURIComponent(issuerAddr)}/credentials?limit=${dbLimit}&offset=0`);\n"
                   "      const out: unknown[] = [(dbPage.items ?? []).filter((x) => x.merkle_root === root && x.status_index != null).map((x) => String(x.status_index))];",
               why="tam ngung lo lay chi so tu CSDL (F1: khong phu thuoc CSDL)"),
    # Phase 2 (S7.10): nut 'Ky va thu hoi DID' chi cho root. Khong co doan P3_SEGS nen chay ca pha 2 (lau hon).
    # 143.17: r1/r2/r3 (P10) va w2 (Verify) bi trung khoa voi r1..r3 (R141) va w2 (RosterView) o phan sau => Python giu muc SAU, muc nay am tham mat. Doi ten: r1p10 r2p10 r3p10 w2v.
    # 07/12/2026 (TASK 138.21): fullnode gia tra DUNG thong diep that khi goi chua co module/ham (400 invalid_input). r1: bo hai nhanh regex moi cua
    # isFunctionMissing (dang truoc fixer) => root_hold bi coi la loi chuoi, *_coded khong ve duoc ham cu => P10.1/P10.3 do. r2: bo ve ham cu. r3: TrustWindows khong nhan ra "thieu".
    "r1p10": dict(file="frontend/src/lib/chain.ts", segs="P10", expect=r"HONG (P10\.(1|3)|SEG-S0-root .*khoi phuc vi bi chan: \S)",
               old=r"|ModuleId \{[\s\S]{0,300}?\} can't be found|could not find (?:entry |view )?function by/i.test(raw);", new="/i.test(raw);",
               why="isFunctionMissing khong nhan thong diep that (1)(2)(3) cua fullnode Movement"),
    "r2p10": dict(file="frontend/src/hooks/useChain.ts", segs="P10", expect=r"HONG P10\.3",
               old="    if (!r.missing) return r;\n    codedMissing = true;", new="    return r; // MUTATION r2: khong ve ham cu khi thieu *_coded\n    codedMissing = true;",
               why="runWithReason khong ve ham cu khi goi chua co *_coded"),
    "r3p10": dict(file="frontend/src/components/TrustWindows.tsx", phase="2", segs="S7-admin-tam-ngung-issuer", expect=r"HONG S7\.1w",
               old='        if (isFunctionMissing(e)) return "missing" as const;', new='        if (false) return "missing" as const; // MUTATION r3',
               why="TrustWindows coi module thieu la loi chuoi (khong hien 'chua ho tro')"),
    "u5": dict(file=FE + "admin/IdentitiesTab.tsx", phase="2", segs="S7-admin-khong-co-nut-thu-hoi-DID", expect=r"HONG S7\.10",
               old="              {callerIsRoot && (", new="              {(callerIsRoot || true) && ( // MUTATION u5: admin thuong thay nut thu hoi DID",
               why="admin thuong thay nut 'Ky va thu hoi DID' (F1)"),
    # 92.10: tra lai sau hanh dong (refresh) khong duoc xoa banner 'Da tam ngung ca lo' va o 'Go lai 8 ky tu'.
    # (P7.1 cua pha 3 KHONG bat duoc dot bien nay: da thu, ui=true vi visible() thay banner truoc khi tra lai xoa no.)
    "u7": dict(file=FE + "admin/CredentialsTab.tsx", phase="2", segs="S7-admin-tam-ngung-lo", expect=r"HONG S7\.7",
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
    "n1": dict(file=FE + "Verify.tsx", phase="2", segs="S4-tham-khao-dat", expect=r"HONG S4\.14b",
               old='      {c.passed === true ? <Badge tone="ok">Đạt</Badge>\n        : c.passed === null',
               new='      {c.passed === true ? <Badge tone={c.advisory ? "muted" : "ok"}>Đạt</Badge> /* MUTATION n1 */\n        : c.passed === null',
               why="phep tham khao dat lai chip xam"),
    # n2: phep tham khao 'Khong kiem duoc' lai vang => S5.14 do.
    "n2": dict(file=FE + "Verify.tsx", phase="2", segs="S5-chuoi", expect=r"HONG S5\.14",
               old='<Badge tone={c.advisory ? "muted" : "warn"}>Không kiểm được</Badge>',
               new='<Badge tone="warn">Không kiểm được</Badge> /* MUTATION n2 */',
               why="phep tham khao khong kiem duoc lai chip vang"),
    # n3: bo dong 'Neo luc' => S4.15 do.
    "n3": dict(file=FE + "Verify.tsx", phase="2", segs="S4-tham-khao-dat", expect=r"HONG S4\.15",
               old='{c.name === "Gốc Merkle do đơn vị cấp neo trên chuỗi" && c.passed === true && c.vcId\n',
               new='{false && c.name === "Gốc Merkle do đơn vị cấp neo trên chuỗi" && c.passed === true && c.vcId /* MUTATION n3 */\n',
               why="bo dong 'Neo luc'"),
    # n4: bao cao may chu tra lai chip xam 'Tham khao' cho phep tham khao => P9.7 do (pha 3, doan P9g).
    "n4": dict(file=FE + "Verify.tsx", segs="P9g", expect=r"HONG P9\.7",
               old='                    {c.passed ? (\n                      <Badge tone="ok">Đạt</Badge>\n                    ) : c.advisory ? (',
               new='                    {c.advisory ? <Badge tone="muted">Tham khảo</Badge> /* MUTATION n4 */ : c.passed ? (\n                      <Badge tone="ok">Đạt</Badge>\n                    ) : c.advisory ? (',
               why="bao cao may chu: phep tham khao dat tra lai chip xam 'Tham khao'"),
    # 113 (05/12/2026). v1: cap lo chi danh dau dong loi DAU TIEN (S2.7 phai do); v2: cong "chi hien noi dung khi xac thuc"
    # de lot truong hop chua kiem xong (ho ten lo ra trang khi chuoi hong: S5.1c phai do). (Ban v2 cu "dung san noi dung
    # trong <details> dong" la dot bien TUONG DUONG: <details> dong thi noi dung van khong hien, nen da bo.)
    "v1": dict(file=FE + "Issuer.tsx", phase="2", segs="S2-cap-lo", expect=r"HONG S2\.7",
               old="          bad.push(i);\n          return null;",
               new="          if (bad.length === 0) bad.push(i); else delete byRow[i]; // MUTATION v1\n          return null;",
               why="cap lo chi danh dau dong loi dau tien"),
    "v2": dict(file=FE + "Verify.tsx", phase="2", segs="S5-chuoi", expect=r"HONG S5\.1c",
               old="  if (note !== \"ok\") {\n    return (\n      <div className=\"mt-3\">",
               new="  if (note === \"notAuthentic\" || note === \"vpOnly\") { // MUTATION v2: chua kiem xong (unknownIssuer) van hien noi dung\n    return (\n      <div className=\"mt-3\">",
               why="noi dung hien ca khi chua kiem xong don vi cap (chuoi khong tra loi)"),
    # 116 (A1/A2). w1: go viec hien ten don vi o Verify.tsx (S4.17 phai do); w2: go muc "Nguoi xuat trinh" (S4.18 phai do).
    # 120: w1 old/new theo ma moi (dong "Don vi cap: <ten> · ma <code>" cua the; ten chi khi issuerName co) => S4.17/S4.21 do.
    "w1b": dict(file=FE + "Verify.tsx", phase="2", segs="S4-tham-khao-dat", expect=r"HONG S4\.(17|21)",
               old="                    {card.issuerLine.name\n                      ? <>", new="                    {false && card.issuerLine.name\n                      ? <>",
               why="the van bang khong hien ten/ma don vi cap (chi hien DID)"),
    "w2v": dict(file=FE + "Verify.tsx", phase="2", segs="S4-tham-khao-dat", expect=r"HONG S4\.18",
               old="  const presenter = client && (", new="  const presenter = false && client && ( // MUTATION w2: bo muc Nguoi xuat trinh",
               why="trang xac minh khong con muc 'Nguoi xuat trinh' (S4.18 do; S4.16, S5.1d cung do)"),
    # 117/120 (trang xac minh theo the van bang). 120: bo cuc gop ("(ap cho N van bang)", mergeChecks) da go; x1 doi sang rao moi:
    # thu muc nhan/ten don vi phai theo authenticByVcId. Khong co ca e2e dung van bang gia (khoa luan: can export ClientResult de render thuan)
    # nen x1 chi bat duoc khi co ca "Don vi cap khai: ... (chua xac thuc)" => KHONG khai bao o day (xem handoff).
    # x1: chu thich hien ten don vi khi xac thuc, doi lai: bo hang "Luu van bang vao ket" xac nhan => khai bao o nhom PendingCredentials ben duoi.
    "x2": dict(file=FE + "Verify.tsx", phase="2", segs="S4-the-van-bang", expect=r"HONG S(4\.20|6\.2a)",
               old='{st && <Badge tone={st.state === "valid" ? "ok" : st.state === "unknown" ? "muted" : "bad"}>{st.label}</Badge>}',
               new='{false && st && <Badge tone={st.state === "valid" ? "ok" : st.state === "unknown" ? "muted" : "bad"}>{st.label}</Badge>} {/* MUTATION x2: bo badge trang thai */}',
               why="the van bang khong con badge trang thai"),
    # 120 (muc cho nhan). y1: "Nhan vao ket" luu thang (khong qua khung xac nhan) => S3.0d do; y2: "Nhan tat ca" luu thang => S3.0e do;
    # y3: loi lay khoa don vi cap bi coi la khoa rac (=> authentic false thay vi null "Chua kiem duoc") => S3.0b do.
    "y1": dict(file="frontend/src/components/PendingCredentials.tsx", phase="2", segs="S3-cho-nhan", expect=r"HONG S3\.0d",
               old='onClick={() => setConfirmOf({ kind: "one", id: r.vcId })}', new='onClick={() => { void accept(r.vcId); }} /* MUTATION y1: luu thang, khong xac nhan */',
               why="'Nhan vao ket' luu ngay, khong qua khung xac nhan"),
    "y2": dict(file="frontend/src/components/PendingCredentials.tsx", phase="2", segs="S3-cho-nhan", expect=r"HONG S3\.0e",
               old='onClick={() => setConfirmOf({ kind: "all" })}', new='onClick={() => { void acceptAll(); }} /* MUTATION y2: luu thang */',
               why="'Nhan tat ca' luu ngay, khong qua khung xac nhan"),
    "y3": dict(file="frontend/src/components/PendingCredentials.tsx", phase="2", segs="S3-cho-nhan", expect=r"HONG S3\.0b",
               old="  catch { return null; }\n};\n\nconst addrKey", new='  catch { return "0x" + "00".repeat(32); } /* MUTATION y3: loi => khoa rac */\n};\n\nconst addrKey',
               why="loi lay khoa don vi cap => khoa rac (authentic=false) thay vi null (chua kiem duoc)"),
    # 136.2: S4.3 phai co POST ghi lich su 2xx + dong 'Hop le' o /verifier. h1: giao dien khong con goi /record (POST thuong, khong ghi lich su) => S4.3 do.
    "h1": dict(file="frontend/src/pages/Verify.tsx", phase="2", segs="S4-verifier-co-vi", expect=r"HONG S4\.3 ",
               old='`/verify/share/${encodeURIComponent(t)}${canRecord ? "/record" : ""}`', new='`/verify/share/${encodeURIComponent(t)}${canRecord && false ? "/record" : ""}` /* MUTATION h1 */',
               why="giao dien khong ghi lich su xac minh (khong goi /record)"),
    # 123 (T2/A12): the van bang tinh o verifyView.cardOf. z1: coi 'chua kiem xong' (null) la da xac thuc => the hien 'Don vi cap:' thay 'Don vi cap khai: (chua xac thuc)' (S5.1c2);
    # z2: mo ta khong cong theo xac thuc => chuoi hong van hien '... Nguoi hoc chon tung thuoc tinh ...' (S5.1c2); z3: bo mo ta khoi the => S4.21b do.
    "z1": dict(file="frontend/src/lib/verifyView.ts", phase="2", segs="S5-chuoi", expect=r"HONG S5\.1c2",
               old="const trusted = client?.authenticByVcId?.[id] === true;", new="const trusted = client?.authenticByVcId?.[id] !== false; // MUTATION z1",
               why="chua kiem xong don vi cap (chuoi hong) van coi la xac thuc"),
    "z2": dict(file="frontend/src/lib/verifyView.ts", phase="2", segs="S5-chuoi", expect=r"HONG S5\.1c2",
               old="description: credentialDescription(vc, trusted),", new="description: credentialDescription(vc, true), // MUTATION z2",
               why="mo ta van bang hien ca khi chua xac thuc"),
    "z3": dict(file="frontend/src/lib/verifyView.ts", phase="2", segs="S4-the-van-bang", expect=r"HONG S4\.21b",
               old="description: credentialDescription(vc, trusted),", new="description: null, // MUTATION z3",
               why="the van bang khong con dong mo ta"),
    # 12/12/2026 ban ky danh sach trang thai. sg1: khoi khong nam duoi khoa "issuer" nen thu hoi xong khong tu nhac => S6.9b do; sg2: ky nham dai bit thu hoi
    # cho ca hai muc dich (dich vu tu choi 409) => S6.9c do.
    "sg1": dict(file="frontend/src/components/SignedStatusLists.tsx", phase="2", segs="S6-ky-lai-sau-thu-hoi", expect=r"HONG S6\.9b",
                old='    queryKey: ["issuer", "status-list-signed"],\n    queryFn', new='    queryKey: ["status-list-signed"], // MUTATION sg1\n    queryFn',
                why="thu hoi xong khong nhac ky lai"),
    "sg2": dict(file="frontend/src/components/SignedStatusLists.tsx", phase="2", segs="S6-ky-lai-sau-thu-hoi", expect=r"HONG S6\.9c",
                old="views.getStatusList(wallet.address, p.code)", new="views.getStatusList(wallet.address, 0) /* MUTATION sg2 */",
                why="ky dai bit thu hoi cho ca muc dich tam ngung"),
    # 123 (U1/U2). y4: 'Huy' o khung xac nhan MOT van bang lai luu (S3.0d do); y4b: 'Huy' o khung 'Nhan tat ca' lai luu het (S3.0e do);
    # y5: sau 'Kiem lai' khong go trang thai 'dang kiem lai' (nut 'Kiem lai' ket bi khoa => S3.0b2 do). (Mot dot bien 'Kiem lai khong xoa keyFail' la TUONG DUONG o e2e:
    # khi da co bao cao thi keyFail khong con duoc doc; lan tai kiem sau do cung tu dat lai keyFail, nen khong khai bao.)
    "y4": dict(file="frontend/src/components/PendingCredentials.tsx", phase="2", segs="S3-cho-nhan", expect=r"HONG S3\.0d",
               old='onClick={() => { void accept(r.vcId); }}>Xác nhận lưu</button>\n                      <button type="button" className="btn-secondary" onClick={() => setConfirmOf(null)}>Huỷ</button>',
               new='onClick={() => { void accept(r.vcId); }}>Xác nhận lưu</button>\n                      <button type="button" className="btn-secondary" onClick={() => { void accept(r.vcId); }}>Huỷ</button> {/* MUTATION y4 */}',
               why="'Huy' o khung xac nhan mot van bang lai luu van bang"),
    "y4b": dict(file="frontend/src/components/PendingCredentials.tsx", phase="2", segs="S3-cho-nhan", expect=r"HONG S3\.0e",
               old='{`Xác nhận lưu ${acceptable.length} văn bằng`}\n            </button>\n            <button type="button" className="btn-secondary" onClick={() => setConfirmOf(null)}>Huỷ</button>',
               new='{`Xác nhận lưu ${acceptable.length} văn bằng`}\n            </button>\n            <button type="button" className="btn-secondary" onClick={() => { void acceptAll(); }}>Huỷ</button> {/* MUTATION y4b */}',
               why="'Huy' o khung 'Nhan tat ca' lai luu het"),
    "y5": dict(file="frontend/src/components/PendingCredentials.tsx", phase="2", segs="S3-cho-nhan", expect=r"HONG S3\.0b2",
               old="      setRechk((s) => { const n = new Set(s); group.forEach((x) => n.delete(x.vcId)); return n; });\n    }\n  };\n  const accept",
               new="      /* MUTATION y5: khong go trang thai dang kiem lai */\n    }\n  };\n  const accept",
               why="sau 'Kiem lai' khong go trang thai 'dang kiem lai': nut 'Kiem lai' ket bi khoa"),
    # p1/p2 (pha 1, 5.2g/5.2h): quyen tren chuoi doi sau khi ghi ho so (get_role version+1).
    # p1: so khop 'can cap nhat' lay phien ban quyen tu CHINH tai lieu thay vi chuoi => dai nhac khong hien lai (5.2h do; 5.2a van xanh). p2: khoi 'Ho so DID' luon 'Khop chuoi' (5.2g do).
    "p1": dict(file="frontend/src/components/DidProfileView.tsx", phase="1", segs="5-doi-quyen", expect=r"HONG 5\.2h",
               old="role: profile.role, grantedBy: profile.grantedBy, grantedAt: profile.grantedAt, roleVersion: profile.roleVersion,",
               new="role: profile.role, grantedBy: profile.grantedBy, grantedAt: profile.grantedAt, roleVersion: Number(((doc as Json)[\"vnu:profile\"] as Partial<DidProfile> | undefined)?.roleVersion ?? profile.roleVersion), // MUTATION p1",
               why="'can cap nhat' khong so phien ban quyen voi chuoi: dai nhac khong hien lai khi quyen doi"),
    "p2": dict(file="frontend/src/components/DidProfileView.tsx", phase="1", segs="5-doi-quyen", expect=r"HONG 5\.2g",
               old="queryFn: () => checkProfileAgainstChain(profile!, address),",
               new="queryFn: async () => ({ role: \"match\", grantedBy: \"match\", grantedAt: \"match\", roleVersion: \"match\" } as const), // MUTATION p2",
               why="khoi 'Ho so DID' luon 'Khop chuoi' (khong doi chieu get_role)"),
    # 123.5: Holder.tsx dung vaultTitle (nhan + nganh) de phan biet nhieu van bang cung loai; doi lai credentialTitle (khong trusted) => chi nhan, certOf khong tim thay 'P3-A-xxx'.
    "vt1": dict(file=FE + "Holder.tsx", segs="P1", expect=r"HONG P1\.1",
                old="{vaultTitle(plainOf(c.vc_id), c.vc_type)}", new="{vaultTitle(null, c.vc_type)}{/* MUTATION vt1: chi nhan loai */}",
                why="Ket hien tieu de chi nhan loai, mat nganh"),
    # 123.5: summaryOf bo doi so trusted => khung xac nhan hien nhan loai tran, khac the cho nhan (S3.0d2).
    "vt2": dict(file="frontend/src/components/PendingCredentials.tsx", phase="2", segs="S3-cho-nhan", expect=r"HONG S3\.0d2",
                old="(authenticOf(r.vcId) === true ? vaultTitle : credentialTitle)(o.plain, r.meta.vcType)", new="credentialTitle(o.plain, r.meta.vcType) /* MUTATION vt2 */",
                why="khung xac nhan luu: tieu de khong theo trang thai xac thuc"),
    # Tiet lo chon loc. sd1: Holder.tsx bo buoc chon => ban chia se mang du muc (S4.41 do); sd2: xem truoc khong theo lua chon (S4.40 do).
    "sd1": dict(file="frontend/src/pages/Holder.tsx", phase="2", segs="S4-chon-thuoc-tinh", expect=r"HONG S4\.41",
                old="plain: selectDisclosures(plains.get(r.vcId)!, disclose[r.vcId] ?? [])", new="plain: plains.get(r.vcId)! /* MUTATION sd1 */",
                why="ban chia se gui ca thuoc tinh nguoi hoc khong chon"),
    "sd2": dict(file="frontend/src/components/DisclosurePicker.tsx", phase="2", segs="S4-chon-thuoc-tinh", expect=r"HONG S4\.40",
                old="vc={selectDisclosures(vc, selected)}", new="vc={vc} /* MUTATION sd2 */",
                why="xem truoc hien ca thuoc tinh khong duoc tiet lo"),
    # 137.11 (#4 "Danh cho" + ma dung mot lan): phase 2, doan S4-danh-cho-* (pha 2 chua co bo loc doan nen chay ca pha).
    # da1: Verify.tsx khong hien hang "Danh cho" => S4.31 do. da2: Holder.tsx bo truyen audience vao presentationPayload => lien ket khong co domain => S4.31/S4.33/S4.34 do.
    # da3: Verify.tsx khong goi markSeen => mo lan 2 khong canh bao => S4.34 do.
    "da1": dict(file="frontend/src/pages/Verify.tsx", phase="2", segs="S4-danh-cho-dung-ben", expect=r"HONG S4\.31",
                old="        {audienceOf && (\n", new="        {false && audienceOf && ( /* MUTATION da1 */\n",
                why="trang xac minh khong hien hang 'Danh cho'"),
    "da2": dict(file="frontend/src/pages/Holder.tsx", phase="2", segs="S4-danh-cho-dung-ben,S4-danh-cho-sai-ben,S4-danh-cho-ma-da-dung", expect=r"HONG S4\.3[134]",
                old='undefined, domain !== "" ? { domain, challenge: newChallenge() } : undefined);', new="undefined, undefined); /* MUTATION da2: bo audience */",
                why="liên ket khong mang domain/challenge du nguoi hoc da nhap 'Danh cho'"),
    "da3": dict(file="frontend/src/pages/Verify.tsx", phase="2", segs="S4-danh-cho-ma-da-dung", expect=r"HONG S4\.34",
                old='ch !== "" && !seen?.has(ch)) markSeen(', new='ch !== "" && !seen?.has(ch) && false) markSeen( /* MUTATION da3 */',
                why="khong ghi ma da thay => mo lan 2 khong canh bao"),
    "u3": dict(file=FE + "Holder.tsx", segs="P3", expect=r"HONG P3\.1",
               old="const t = setInterval(() => { if (!document.hidden) void sync(); }, SYNC_EVERY_MS);",
               new="const t = setInterval(() => { void sync(); }, SYNC_EVERY_MS); // MUTATION u3",
               why="chu ky dong bo khong kiem document.hidden"),
    "u4": dict(file="frontend/src/hooks/usePickedPlains.ts", segs="P2", expect=r"HONG (P2\.1|SEG-P2-chia-se)",
               old="  for (const r of records) {", new="  for (const r of records.slice(0, 1)) { // MUTATION u4: chi mo van bang dau tien",
               why="chia se khong giai ma theo yeu cau van bang o trang khac"),
    # Vong 140 (09/12/2026): admin KHONG thay quan tri vien (chi root); danh sach biet TONG nen khong co trang rong.
    "w1": dict(file=FE + "admin/OverviewTab.tsx", segs="P9a", expect=r"HONG P9\.1",
               old="    ...(isRoot ? [{", new="    ...(isRoot || true ? [{ // MUTATION w1: admin cung thay o quan tri vien",
               why="Tong quan cua admin hien so quan tri vien (chi root duoc thay)"),
    "w2": dict(file="frontend/src/components/RosterView.tsx", segs="P4", expect=r"HONG P4\.3",
               old="hasNext={!!data && (page + 1) * PAGE_SIZE < data.total}",
               new="hasNext={!!data && data.items.length >= PAGE_SIZE /* MUTATION w2: bo qua tong, doan theo so muc */}",
               why="phan trang doan 'con trang sau' theo so muc thay vi tong may chu tra (trang rong)"),
    # Hotfix 141 (hotfix/bo-cuc-141): moi rao mot dot bien; ca bat o doan R141 cua pha 3.
    "r1": dict(file=FE + "Account.tsx", segs="R141", expect=r"HONG R141\.1",
               old="            Tải tệp khoá (.json)\n", new="            Tải tệp khoá {/* MUTATION r1: doi nhan nut */}\n",
               why="nut 'Tai tep khoa (.json)' o /account doi nhan => khong tim thay"),
    "r2": dict(file="frontend/src/components/ui.tsx", segs="R141", expect=r"HONG R141\.8",
               old='truncate ? "inline-flex items-center gap-2 whitespace-nowrap" : "inline-flex items-center gap-2 min-w-0"',
               new='truncate ? "inline-flex flex-wrap items-center gap-2" : "inline-flex items-center gap-2 min-w-0" /* MUTATION r2: bo whitespace-nowrap */',
               why="Mono bo whitespace-nowrap: nut chep xuong dong rieng trong o hep"),
    "r3": dict(file=FE + "Holder.tsx", segs="R141", expect=r"HONG R141\.6",
               old="        pendingCount > 0 ? (", new="        pendingCount > 0 && false ? ( // MUTATION r3: luon hien Empty",
               why="ket trong luon hien the 'Chua co van bang' du con van bang cho nhan"),
    "r4": dict(file="frontend/src/components/Layout.tsx", segs="R141", expect=r"HONG R141\.5",
               old='    if (!loc.hash || loc.hash.includes("=")) return;', new='    if (true as boolean) return; // MUTATION r4: khong cuon toi neo',
               why="bo cuon toi neo #id khi dieu huong trong ung dung"),
    "r5": dict(file="frontend/src/components/ui.tsx", segs="R141", expect=r"HONG R141\.10",
               old='items.length === 2 ? "grid-cols-2"', new='items.length === 2 ? "grid-cols-2 lg:grid-cols-4" /* MUTATION r5 */',
               why="Ledger 2 muc lai chi chiem nua hang o 1440"),
    "r6": dict(file=FE + "Issuer.tsx", segs="R141", expect=r"HONG R141\.9",
               old='<h3 className="text-base font-semibold mb-3">Văn bằng cấp theo tháng</h3>',
               new='<h3 className="text-base font-semibold mb-3">Tình trạng văn bằng đã cấp</h3> {/* MUTATION r6: tieu de cu tro lai */}',
               why="tieu de 'Tinh trang van bang da cap' xuat hien lai (va mat bieu do theo thang)"),
    # Vong 143 (TASK 143.7): moi rao moi mot dot bien; ca bat o cac doan R143a..g cua pha 3. Ten q1..q7 (u1..u4 da dung cho dot bien khac).
    # q1 (F7): khoi phuc khong cat vao ket => thong bao van "Da khoi phuc N" nhung o nguoi nhan van trong (R143.3b do).
    "q1": dict(file="frontend/src/lib/recoverIssued.ts", segs="R143c", expect=r"HONG R143\.3b",
               old='      await vault.put("issuer", c.vc_id, r.envelope, {',
               new='      if (false as boolean) await vault.put("issuer", c.vc_id, r.envelope, { // MUTATION q1: khong cat vao ket',
               why="recoverIssued khong goi vault.put: o nguoi nhan van 'chua co tren thiet bi'"),
    # q2 (B6): tam ngung ca lo khong ghi chi muc => cot status trong CSDL lech chuoi (R143.6 do).
    "q2": dict(file=FE + "admin/CredentialsTab.tsx", segs="R143e", expect=r"HONG R143\.6",
               old='            await api.post("/admin/credentials/batch", { action: "suspend", vcIds: ids, ...reasonBody(code, coded), txHash: out.hash });',
               new='            if (false as boolean) await api.post("/admin/credentials/batch", { action: "suspend", vcIds: ids, ...reasonBody(code, coded), txHash: out.hash }); // MUTATION q2',
               why="tam ngung ca lo khong POST ghi chi muc (B6)"),
    # q3 (F6): nut kich hoat lai bo dieu kien "moi muc chon dang tam ngung" (chi con can co muc chon) => chon lan van bam duoc (R143.5d do).
    "q3": dict(file="frontend/src/components/ReviewPanel.tsx", segs="R143e", expect=r"HONG R143\.5d",
               old="disabled={!allSuspended || tooMany || mixed || !!reasonErr || tx.busy}",
               new="disabled={!chosen.length || tooMany || mixed || !!reasonErr || tx.busy} /* MUTATION q3: bo dieu kien moi muc dang tam ngung */",
               why="nut kich hoat lai mo khi chon lan (khong chi van bang tam ngung)"),
    # q4 (F1): cum so lieu quay lai tab mac dinh 'Cap van bang moi' (R143.1a do).
    "q4": dict(file=FE + "Issuer.tsx", segs="R143a", expect=r"HONG R143\.1a",
               old='        <TabPanel id="cap">\n          <IssueCard />',
               new='        <TabPanel id="cap">\n          {stats.data && <IssuerStatsBlock stats={stats.data} />} {/* MUTATION q4: thong ke quay lai tab Cap van bang */}\n          <IssueCard />',
               why="thong ke issuer hien lai o tab 'Cap van bang moi'"),
    # q5 (F2): Ledger 5 muc bo lop 5 cot => 5 the khong cung hang o 1280 (R143.1b do).
    "q5": dict(file="frontend/src/components/ui.tsx", segs="R143a", expect=r"HONG R143\.1b",
               old='items.length === 5 ? "grid-cols-2 sm:grid-cols-3 lg:grid-cols-5"',
               new='items.length === 5 ? "grid-cols-2 sm:grid-cols-3 lg:grid-cols-3" /* MUTATION q5 */',
               why="Ledger 5 muc chi 3 cot o 1280 (xuong 2 hang)"),
    # q6 (F3): cot bieu do khong doi dong hien thi khi focus ban phim (R143.7b do).
    "q6": dict(file="frontend/src/components/charts.tsx", segs="R143g", expect=r"HONG R143\.7b",
               old="onMouseEnter={() => setHover(i)} onFocus={() => setHover(i)} onClick={() => setHover(i)}",
               new="onMouseEnter={() => setHover(i)} onClick={() => setHover(i)} /* MUTATION q6: bo onFocus */",
               why="cot bieu do thang khong theo focus ban phim"),
    # q7 (F6): nut 'Ky va kich hoat lai' ky ham tam ngung thay vi kich hoat lai (R143.5c do).
    "q7": dict(file="frontend/src/components/ReviewPanel.tsx", segs="R143e", expect=r"HONG R143\.5c",
               old='action === "reinstate" ? ENTRY.statusReinstateCoded : ENTRY.statusSuspendCoded',
               new='ENTRY.statusSuspendCoded /* MUTATION q7: kich hoat lai ky nham ham tam ngung (coded) */',
               why="kich hoat lai ky status_list::suspend_coded (143.17: sau khi ghep, duong coded la duong chay that; old cu o nhanh legacyFn khong con duoc chay)"),
    # 143.17 (ban ghep main vao dev). q8: nhanh legacy (goi chua co *_coded) cua kich hoat lai ky nham suspend: duong nay KHONG co ca e2e
    # (P10.3 chi kiem suspend); ghi lai o day la dot bien SONG co chu y neu chay (xem bao cao 143.17) - khong dang ky de tranh bao "bi bat" sai.
    # q9: RootHoldNote khong bao gio hien (lo bi tam giu van trong nhu binh thuong) => R143.8a/8b do.
    "q9": dict(file="frontend/src/components/RootHoldNote.tsx", segs="R143h", expect=r"HONG R143\.8a",
               old="  if (!q.data || !q.data.held) return null;",
               new="  if (true as boolean) return null; // MUTATION q9: RootHoldNote khong bao gio hien",
               why="lo dang bi tam giu khong co canh bao khi mo lo"),
    # q10: RootHoldNote o cap bang (luon, khong chi lo dang mo) => tai bang lo da goi view moi dong (R143.8b dem loi goi do).
    "q10": dict(file=FE + "admin/CredentialsTab.tsx", segs="R143h", expect=r"HONG R143\.8b",
                old="below={(b) => (openRoot === b.merkleRoot ? <RootHoldNote root={b.merkleRoot} /> : null)}",
                new="below={(b) => <RootHoldNote root={b.merkleRoot} />} /* MUTATION q10: doc tam giu cho moi dong */",
                why="bang lo goi is_root_suspended cho moi dong (khong lười)"),
    # q11: RootHoldNote doc dung gia tri sai: coi 'khong tam giu' la tam giu => lo khong giu van hien canh bao (R143.8c do).
    "q11": dict(file="frontend/src/components/RootHoldNote.tsx", segs="R143h", expect=r"HONG R143\.8c",
                old="  if (!q.data || !q.data.held) return null;",
                new="  if (!q.data) return null; // MUTATION q11: bo kiem held",
                why="lo khong bi tam giu van hien 'Lo dang bi tam giu'"),
    # 144 (gop y video demo; tren main ten w1/w2): v144a: o loai van bang bo loc theo mat na (S1.4 do); v144b: nut ky khong xet loi nam (S2.2b do: nam 8 so van ky duoc).
    "v144a": dict(file=FE + "Issuer.tsx", phase="2", segs="S1-loai-theo-quyen", expect=r"HONG S1\.4",
               old="{allowed.types.map((t) => <option key={t.bit} value={t.bit}>{t.label}</option>)}",
               new="{ISSUABLE_VC_TYPES.map((t) => <option key={t.bit} value={t.bit}>{t.label}</option>)} {/* MUTATION w1 */}",
               why="o loai van bang lai du 5 loai"),
    "v144b": dict(file="frontend/src/lib/vcBuild.ts", phase="2", segs="S2-ca-am", expect=r"HONG S2\.2b",
               old='if (kind === "degree") {\n    const y = r.year.trim();',
               new='if (false) { // MUTATION w2\n    const y = r.year.trim();',
               why="bo kiem nam 4 chu so"),
    # 12/12/2026: don vi ke nhiem (trust_window) o the van bang va khung quan tri don vi.
    # 12/12/2026: yeu cau xac minh, pha yc (request.mjs, khong co bo loc doan).
    "yc1": dict(file=FE + "AnswerRequest.tsx", phase="yc", segs="", expect=r"HONG Y3 ",
                old="confirm?.checked === false || ", new="",
                why="gui duoc ma chua xac nhan da doi chieu DID cua ben hoi khong ro"),
    "yc2": dict(file="frontend/src/components/VerifyRequestPanel.tsx", phase="yc", segs="", expect=r"HONG Y15 ",
                old="          storeAnswer(sessionStorage, wallet.address, req.id, answer);\n",
                new="          void storeAnswer; // MUTATION yc2: khong cat xuong thiet bi, mo thang tu bo nho\n",
                why="khong cat tra loi truoc khi mo: F5 luc dang kiem la mat"),
    "yc3": dict(file=FE + "AnswerRequest.tsx", phase="yc", segs="", expect=r"HONG Y8 ",
                old="await api.postAnonymous(`/vp-requests/${req.id}/answer`", new="await api.post(`/vp-requests/${req.id}/answer`",
                why="nop tra loi kem phien dang nhap cua nguoi hoc"),
    "yc4": dict(file="frontend/src/lib/vcStore.ts", phase="yc", segs="", expect=r"HONG Y8c ",
                old="await api.getAnonymous<{ public_key_hex: string }>", new="await api.get<{ public_key_hex: string }>",
                why="lay khoa don vi cap kem phien dang nhap ngay trang tra loi"),
    "yc5": dict(file="frontend/src/components/Layout.tsx", phase="yc", segs="", expect=r"HONG Y8c ",
                old=' && loc.pathname !== "/wallet");', new=");",
                why="mo vi roi quay lai trang tra loi: khung trang goi /authority/root kem phien"),
    # 13/12/2026 (ra soat lan 2): bao cao ve luc tab an, khong cat duoc tra loi, kiem lai ve tre, canh bao khong neu thuoc tinh.
    "yc6": dict(file="frontend/src/components/VerifyRequestPanel.tsx", phase="yc", segs="", expect=r"HONG Y18 ",
                old="    if (!document.hidden) { clear(); return; }", new="    clear(); if (!document.hidden) return; // MUTATION yc6",
                why="xoa tra loi ngay ca khi tab an: vi tu khoa la mat bao cao"),
    "yc7": dict(file="frontend/src/components/VerifyRequestPanel.tsx", phase="yc", segs="", expect=r"HONG Y18d ",
                old="timer = setTimeout(clear, SEEN_AFTER_MS);", new="clear(); void SEEN_AFTER_MS; void timer; /* MUTATION yc7 */",
                why="xoa ngay luc tab hien lai: vi qua gio khoa trong nhip sau la mat bao cao"),
    "yc8": dict(file="frontend/src/components/VerifyRequestPanel.tsx", phase="yc", segs="", expect=r"HONG Y19 ",
                old="if (!deliver() && !done) {", new="if (!deliver() && false) {",
                why="khong cat duoc tra loi thi man hinh ket 'Dang cho'"),
    "yc9": dict(file="frontend/src/components/VerifyRequestPanel.tsx", phase="yc", segs="", expect=r"HONG Y21 ",
                old="setAnswered((cur) => (cur === answered ? r : cur))", new="setAnswered(r)",
                why="kiem lai ve tre de len yeu cau moi"),
    "yc10": dict(file="frontend/src/components/VerifyRequestPanel.tsx", phase="yc", segs="", expect=r"HONG Y20 ",
                 old="{fields.length === 0 && (", new="{false && (",
                 why="bieu mau khong canh bao khi khong chon thuoc tinh"),
    "yc11": dict(file=FE + "AnswerRequest.tsx", phase="yc", segs="", expect=r"HONG Y20b ",
                 old='"Bên hỏi không nêu thuộc tính nào."', new='""',
                 why="nguoi hoc khong duoc bao ben hoi khong neu thuoc tinh"),
    "sd3": dict(file=FE + "Holder.tsx", phase="2", segs="S4-chon-thuoc-tinh", expect=r"HONG S4\.40b",
                old="{contentless > 0 && (", new="{contentless < 0 && (",
                why="lien ket chia se khong noi dung ma khong canh bao"),
    "kn1": dict(file=FE + "Verify.tsx", segs="KN", expect=r"HONG KN\.2",
                old="<SuccessorNote address={card.successor?.address} name={card.successor?.name} />", new="{/* MUTATION kn1 */}",
                why="the van bang khong con dong don vi ke nhiem"),
    "kn2": dict(file="frontend/src/components/TrustWindows.tsx", segs="KN", expect=r"HONG KN\.3",
                old="<SuccessorNote address={successor} name={successor ? knownName?.(successor) : undefined} />", new="{/* MUTATION kn2 */}{void knownName}{void SuccessorNote}",
                why="khung quan tri don vi khong con dong don vi ke nhiem"),
    "dk1": dict(file="frontend/src/components/DidCard.tsx", phase="dk", segs="", expect=r"HONG (K2|SEG-K2)",
                old="docKey !== null && docKey !== wallet.publicKeyHex.slice(2);", new="docKey !== null && false;",
                why="doi khoa xong ma tai lieu DID con khoa cu: khong con nhac, viec dut giua chung bi quen"),
    "dk2": dict(file="frontend/src/components/KeyRotation.tsx", phase="dk", segs="", expect=r"HONG K8 ",
                old="if (!wallet || !live || supported.data === false) return null;", new="if (!wallet || !live) return null;",
                why="goi chua co module van hien muc doi khoa"),
    "dk4": dict(file="frontend/src/components/KeyRotation.tsx", phase="dk", segs="", expect=r"HONG K9 ",
                old="  if (supported.data === undefined) {", new="  if (supported.data === undefined) return null;\n  if (supported.data === undefined) {",
                why="mat chuoi thi muc doi khoa va canh bao lan doi do bien mat"),
    "dk3": dict(file="frontend/src/hooks/useWallet.tsx", phase="dk", segs="", expect=r"HONG (K5|SEG-K5)",
                old="const w = await openWallet(address, passphrase);", new="const { unlockWallet } = await import(\"../lib/wallet\"); const w = await unlockWallet(address, passphrase); void openWallet;",
                why="mo vi khong hoi chuoi khi con khoa moi do: mo bang khoa da bi thay, khong vao duoc"),
}

def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

def run(name):
    m = MUT[name]; path = os.path.join(ROOT, m["file"])
    before = sha(path)
    src, why = _guard.mutated_text(path, [(m["old"], m["new"])])
    if why:
        print(f"{name}: KHONG AP DUNG ({why}); bo qua"); return None
    log = os.path.join(ROOT, f".run/agent/90-6-mut-{name}.log")
    with _guard.mutate("ui", path, src.encode("utf-8")):
        mutated = sha(path)
        ph = m.get("phase", "3")
        # Chi phase3.mjs co bo loc doan (P3_SEGS). phase1.mjs/phase2.mjs CHUA doc P1_SEGS/P2_SEGS nen muc pha 1/2 chay ca pha.
        # Dat UI_FULL=1 de chay ca pha 3 (bo loc doan) khi nghi ngo.
        segenv = {"P3_SEGS": m["segs"]} if ph == "3" and not os.environ.get("UI_FULL") else {}
        env = {**os.environ, "PHASES": ph, "P1_SEGS": "", "P2_SEGS": "", "P3_SEGS": "", **segenv}
        p = _guard.run_group(["./tests/e2e-ui/run.sh"], cwd=ROOT, env=env, timeout=900)
        out = p.stdout + p.stderr
        open(log, "w").write(out)
        hong = [l[:420] for l in out.splitlines() if l.startswith("HONG")]
        red = p.returncode != 0 and any(re.search(m["expect"], l) for l in hong)
    after = sha(path)
    print(f"{name} ({m['why']}): exit={p.returncode} DO={'CO' if red else 'KHONG'} sha_truoc={before[:16]} sha_dotbien={mutated[:16]} sha_sau={after[:16]} khop={after == before}")
    for l in hong: print("   ", l)
    return red and after == before

def baseline(names):
    """Luot moc: chay run.sh tren ma GOC cho cac pha co muc trong manh hien tai (pha 3 loc theo hop cac segs); phai exit 0 va khong dong HONG,
    neu khong thi in ra va exit 2 (dot bien khong co nghia khi moc da do). UI_NO_BASELINE=1 bo qua (CHI dung khi lap nhanh)."""
    if os.environ.get("UI_NO_BASELINE", "").strip() not in ("", "0"):
        print("Luot moc: BO QUA (UI_NO_BASELINE=1, chi dung khi lap nhanh)"); return
    phases = sorted({MUT[n].get("phase", "3") for n in names})
    segs = ",".join(dict.fromkeys(x for n in names if MUT[n].get("phase", "3") == "3" for x in MUT[n]["segs"].split(",")))
    segenv = {"P3_SEGS": segs} if "3" in phases and not os.environ.get("UI_FULL") else {}
    env = {**os.environ, "PHASES": " ".join(phases), "P1_SEGS": "", "P2_SEGS": "", "P3_SEGS": "", **segenv}
    print(f"Luot moc: PHASES='{env['PHASES']}' P3_SEGS='{segenv.get('P3_SEGS', '')}' tren ma goc ...")
    t = time.time()
    p = _guard.run_group(["./tests/e2e-ui/run.sh"], cwd=ROOT, env=env, timeout=1800)
    out = p.stdout + p.stderr
    os.makedirs(os.path.join(ROOT, ".run/agent"), exist_ok=True)
    open(os.path.join(ROOT, ".run/agent/90-6-mut-baseline.log"), "w").write(out)
    hong = [l[:420] for l in out.splitlines() if l.startswith("HONG")]
    if p.returncode != 0 or hong:
        print(f"Luot moc DO: exit={p.returncode}, {len(hong)} dong HONG (log .run/agent/90-6-mut-baseline.log)")
        for l in (hong or out.strip().splitlines()[-12:])[:12]: print("   ", l)
        sys.exit(2)
    print(f"Luot moc XANH: exit=0, khong HONG ({time.time() - t:.0f}s)")

def shard(names):
    """MUT_SHARD=i/n (i tu 0): sap theo pha (on dinh), lay names[i::n]; khong dat => giu nguyen."""
    v = os.environ.get("MUT_SHARD", "").strip()
    if not v:
        return names
    mt = re.fullmatch(r"(\d+)/(\d+)", v)
    if not mt or int(mt.group(2)) < 1 or int(mt.group(1)) >= int(mt.group(2)):
        sys.exit(f"MUT_SHARD sai: {v!r} (dung i/n, n >= 1, 0 <= i < n)")
    i, n = int(mt.group(1)), int(mt.group(2))
    ordered = sorted(names, key=lambda k: MUT[k].get("phase", "3"))
    return ordered[i::n]

if __name__ == "__main__":
    if "--kiem-mau" in sys.argv[1:]:
        sys.exit(_guard.kiem_mau("ui", [(n, os.path.join(ROOT, m["file"]), [(m["old"], m["new"])]) for n, m in MUT.items()]))
    _guard.startup()
    allnames = sys.argv[1:] or list(MUT)
    _unk = [n for n in allnames if n not in MUT]
    if _unk:
        print(f"KHONG CO muc: {', '.join(_unk)} (co: {' '.join(MUT)})"); sys.exit(2)
    names = shard(allnames)
    print(f"manh {os.environ.get('MUT_SHARD') or '-'}: {len(names)}/{len(allnames)} muc: {' '.join(names)}")
    if not names:
        shard_set = bool(os.environ.get("MUT_SHARD", "").strip())
        print("manh rong: khong co muc nao de chay" + (" (MUT_SHARD dat nhung manh khong co muc: sai n hoac ten khong ton tai -> that bai, khong coi la dat)" if shard_set else ""))
        sys.exit(1 if shard_set else 0)
    bad_names = [n for n in names if n not in MUT]
    if bad_names:
        print(f"KHONG CO muc: {', '.join(bad_names)} (co: {' '.join(MUT)})"); sys.exit(2)
    baseline(names)
    res = {}; T0 = time.time()
    for i, n in enumerate(names, 1):
        t = time.time(); res[n] = run(n); el = time.time() - t
        left = (time.time() - T0) / i * (len(names) - i) / 60
        kq = "BO-QUA" if res[n] is None else ("DO" if res[n] else "SONG-SOT/LOI")
        print(f"[{i}/{len(names)}] {n} {kq} {el:.0f}s -- uoc con ~{left:.1f} phut")
    print(res)
    sys.exit(0 if all(res.values()) else 1)
