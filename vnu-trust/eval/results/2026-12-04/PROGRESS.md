
# Vong 98: do tren he thong that (goi 0x9ef94ab3, Render Go + Vercel + Neon prod-20261204)
Moc sha256 .env truoc khi bat dau: .run/98-1/before.sha. Env: .run/98-1/env.sh. Log: .run/98-1/.
Uoc tinh chi phi (tu eval-live/2026-12-01/fee-breakdown-all.json: 241 tx = 0,721 MOVE tong; ~0,08 MOVE/luot co k=256):
 8-10 luot x ~0,10 + 03-flows/06-newapi/05-anchor-small ~0,5 => ~1,5-2 MOVE gas. Ke hoach chuyen: 1 lan 5 MOVE deployer->bank (tran 2 lan, 10 MOVE).
## Nhat ky
- 2026-12-04T04:33:03Z chuyen 5 MOVE deployer->bank tx 0xfebde29f...a9e613 (lan 1/2); 00-prepare --fund xong
- 2026-12-04T04:33:28Z grant_admin tx 0x4c3d68...c9db39 ok; check-admin xanh
- 2026-12-04T04:34:32Z sua cong cu 01-round.mjs: T11(d) admin_revoke_root di qua root-ops.sh (goi moi chi root); flows-state.json stub (chi bank) de root-ops hop le
- 2026-12-04T04:38:22Z luot 1 xong (118/119 buoc; 1 FAIL = POST /admin/batches/:root/revoke bi 403 'Chi root_admin' do admin thuong goi: dung dac ta moi, ky vong cu trong cong cu lac hau; da sua ky vong tu luot 2). root rr1 tx 0xa5f41188..052a9 gas 499
- 2026-12-04T04:52:27Z luot 2,3,4 + 02-latency + 04-sweep xong (log .run/98-1/round-N.log); tiep luot 1(lat),5..9
- 2026-12-04T05:21:31Z luot 1..9 xong, 119/119 buoc moi luot (tru luot 1: 118/119, ly do o tren). Tiep luot 10 (de moi loai tx n>=10), 05-anchor-small, 03-flows, 06-newapi, live-check
- 2026-12-04T05:23:04Z luot 10 hong (admin het gas 0.035 MOVE, 0 tx): da chuyen raw/round-10.json,api-10.json sang extra/failed-*; topup admin 0.4 MOVE bank->admin tx 0x9f31790798..8c30 (gas 185); chay lai luot 10
- 2026-12-04T05:29:54Z luot 10 lai xong 119/119; 05-anchor-small NEW_ISSUER=1: 21 tx ok, chi 0.0174 MOVE (log .run/98-1/anchor-small.log)
- 2026-12-04T05:34:39Z 03-flows PHASE=A: 107/107, 49 tx
- 2026-12-04T05:38:24Z root-ops R1-R5,R12,R13 ok (7 tx); PHASE=B 94/94
- 2026-12-04T05:39:08Z root-ops R6-R8 ok; PHASE=C 26/26
- 2026-12-04T05:39:25Z root-ops R9 ok; PHASE=D 4/4. Tiep 06-newapi
- 2026-12-04T05:40:14Z 06-newapi 24/24, 4 tx
- 2026-12-04T05:41:15Z viet cong cu moi scripts/live-eval/08-extra-tx.mjs (lap renew_issuer/reissue/suspend+reinstate theo k n=12) vi 01-round chi chay moi loai 1 lan/luot
- 2026-12-04T05:47:49Z 08-extra-tx N=12 xong (129 tx): renew n=12, suspend/reinstate k=1,4,16,64 n=12, reissue n=12 (CV gas 0.52 > 0.3 => can lap them). 2 lan chay truoc loi (han approve), da revoke 2 issuer x2 hong (tx 0xbdd702..d31eb, 0xf63444..ca632f)
- 2026-12-04T05:52:07Z 08-extra-tx run2 xong (n tong 24 moi loai); reissue CV van >0.3 (phan bo 2 muc, xem bao cao). Tiep sweep roi live-check
- 2026-12-04T05:55:43Z live-check run1 (STEPS=1..5) 18/18, 0 loi/nhieu; them dong 2.verify-warm vao e2e-ui/live-check.mjs; tiep run 2..12 STEPS=2,4
- 2026-12-04T06:02:28Z live-check run 2..12 (STEPS=2,4) exit 0 het; tiep fee-breakdown, 09-txtable (cong cu moi), summarize
- 2026-12-04 fee-breakdown (230 tx cua 10 luot), 09-txtable (714 tx, 3 that bai da phan loai, 1,178 MOVE gas), summarize, 10-report (SO-LIEU.md). 04-sweep cuoi: 0 vi can gom.
## Ket thuc
Du lieu cuoi: bank 2,8943 MOVE, admin 0,2007 MOVE, deployer 188,83892100 MOVE (18883892100 octa). Chuyen deployer->bank: 1 lan 5 MOVE (tx 0xfebde29f...a9e613).
sha256 chain.env + 3 .env khop .run/98-1/before.sha. Khong cong dich vu nao mo. Khong commit/push.
