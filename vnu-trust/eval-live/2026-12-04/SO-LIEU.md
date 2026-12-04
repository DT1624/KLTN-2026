# So lieu do tren he thong that, goi 0x9ef94ab3 (EVAL_DATE=2026-12-04)

CV > 0,3 danh dau *. Don vi: gas = gas unit; ms = mili giay. So sanh 2026-12-01 chi khi cung ten phep do (goi cu 0x162ce175: hop dong khac).

## A. Giao dich cua 01-round (10 luot): gas

| phep | n | trung vi | IQR | CV | 2026-12-01 (trung vi, n) |
|---|---|---|---|---|---|
| admin_revoke_root | 10 | 510 | 41 | 0.05 | 296 (n=5) |
| anchor_batch(1) | 10 | 3618 | 1016 | 0.18 | 3785 (n=5) |
| anchor_batch(16) | 10 | 5452 | 598 | 0.07 | 5626 (n=5) |
| anchor_batch(256) | 10 | 10791 | 1321 | 0.09 | 11629 (n=5) |
| anchor_batch(4) | 10 | 1583 | 1364 | 0.47 * | 1604 (n=5) |
| anchor_batch(64) | 10 | 12185 | 1981 | 0.09 | 12632 (n=5) |
| approve_issuer | 10 | 468 | 23 | 0.04 | 487 (n=5) |
| register_did | 40 | 463 | 547 | 0.50 * | 454 (n=20) |
| revoke_issuer | 10 | 300 | 15 | 0.03 | 308 (n=5) |
| status_list::reinstate | 10 | 368 | 1 | 0.00 | 372 (n=5) |
| status_list::revoke(16) issuer | 10 | 5183 | 469 | 0.06 | 5965 (n=5) |
| status_list::revoke(256) admin | 10 | 14322 | 1195 | 0.06 | 13525 (n=5) |
| status_list::revoke(64) admin | 10 | 13689 | 1196 | 0.07 | 14178 (n=5) |
| status_list::revoke | 10 | 517 | 10 | 0.01 | 518 (n=5) |
| status_list::suspend | 10 | 514 | 9 | 0.01 | 540 (n=5) |

## A2. Do tre xac nhan giao dich (ky -> xac nhan, ms)

| phep | n | trung vi | IQR | CV | 2026-12-01 (trung vi, n) |
|---|---|---|---|---|---|
| anchor_batch(1) | 10 | 952 | 518 | 0.23 | 1581 (n=5) |
| anchor_batch(16) | 10 | 1163 | 526 | 0.23 | 1584 (n=5) |
| anchor_batch(256) | 10 | 1462 | 20 | 0.07 | 1563 (n=5) |
| anchor_batch(4) | 10 | 1156 | 516 | 0.23 | 1030 (n=5) |
| anchor_batch(64) | 10 | 1468 | 37 | 0.02 | 1598 (n=5) |
| approve_issuer | 10 | 922 | 35 | 0.17 | 1098 (n=5) |
| register_did | 40 | 939 | 62 | 2.81 * | 1014 (n=20) |
| revoke_issuer | 10 | 918 | 26 | 0.03 | 1029 (n=5) |
| status_list::reinstate | 10 | 915 | 38 | 0.18 | 1015 (n=5) |
| status_list::revoke(16) issuer | 10 | 1210 | 524 | 0.23 | 1541 (n=5) |
| status_list::revoke(256) admin | 10 | 1447 | 33 | 0.03 | 1554 (n=5) |
| status_list::revoke(64) admin | 10 | 1446 | 24 | 0.02 | 1579 (n=5) |
| status_list::revoke | 10 | 901 | 25 | 0.19 | 1004 (n=5) |
| status_list::suspend | 10 | 925 | 52 | 0.17 | 1011 (n=5) |

(admin_revoke_root: do ROOT ky qua movement CLI trong root-ops.sh nen ms khong so duoc voi cac giao dich ky bang ma noi bo; gas thi so duoc.)

## B. anchor_batch: gas theo k, tach lo dau cua don vi (f) va so chunk moi (chunksNew) (tu fee-breakdown.json)

| k | f (lo dau don vi) | chunksNew | n | gas trung vi | IQR | CV |
|---|---|---|---|---|---|---|
| 1 | 1 | 1 | 10 | 3618 | 1016 | 0.18 |
| 4 | 0 | 3 | 4 | 985 | 38 | 0.04 |
| 4 | 0 | 4 | 6 | 2355 | 655 | 0.29 |
| 16 | 0 | 12 | 2 | 5164 | 34 | 0.01 |
| 16 | 0 | 13 | 3 | 5316 | 348 | 0.07 |
| 16 | 0 | 14 | 4 | 5838 | 504 | 0.06 |
| 16 | 0 | 15 | 1 | 5476 | 0 | - |
| 64 | 0 | 26 | 1 | 10771 | 0 | - |
| 64 | 0 | 28 | 3 | 11382 | 116 | 0.01 |
| 64 | 0 | 30 | 2 | 12185 | 205 | 0.02 |
| 64 | 0 | 31 | 1 | 13086 | 0 | - |
| 64 | 0 | 34 | 1 | 13476 | 0 | - |
| 64 | 0 | 35 | 2 | 13879 | 86 | 0.01 |
| 256 | 0 | 11 | 1 | 9513 | 0 | - |
| 256 | 0 | 13 | 3 | 10142 | 115 | 0.01 |
| 256 | 0 | 15 | 1 | 10482 | 0 | - |
| 256 | 0 | 16 | 2 | 11352 | 253 | 0.03 |
| 256 | 0 | 18 | 2 | 11532 | 355 | 0.04 |
| 256 | 0 | 20 | 1 | 12544 | 0 | - |

Hoi quy (fee-breakdown.json):

- anchor_batch: storage_octas ~ chunksNew: n=50, he so=[148967.7,24918], R2=0.861
- anchor_batch: storage_octas ~ chunksNew + firstForIssuer: n=50, he so=[17312.8,30820.1,281715], R2=0.970
- revoke: storage_octas ~ chunksNew: n=40, he so=[-38782.6,32439.3], R2=0.993
- revoke: storage_octas ~ chunksNew + firstForIssuer: n=40, he so=[], R2=-
- anchor_batch: exec ~ k: n=50, he so=[747.9,19], R2=0.951
- revoke: exec ~ k: n=40, he so=[960.8,31.6], R2=0.970

## B3. register_did (40 giao dich cua 01-round): gas theo so ghi bang (writes.table)

| writes.table | n | gas trung vi | IQR | CV |
|---|---|---|---|---|
| 3 | 21 | 441 | 25 | 0.12 |
| 4 | 9 | 896 | 104 | 0.12 |
| 5 | 9 | 1014 | 146 | 0.24 |
| 6 | 1 | 1358 | 0 | - |

## C. 08-extra-tx (2 lan x N=12; don vi moi; admin ky, rieng reissue do issuer ky): gas va do tre

| giao dich | n | gas trung vi | gas IQR | gas CV | ms trung vi | ms IQR | ms CV |
|---|---|---|---|---|---|---|---|
| anchor_batch(1) | 2 | 3295 | 25 | 0.01 | 927 | 19 | 0.03 |
| anchor_batch(12) lo chi so cu | 2 | 692 | 4 | 0.01 | 943 | 31 | 0.05 |
| anchor_batch(16) | 2 | 1264 | 508 | 0.57 * | 920 | 7 | 0.01 |
| anchor_batch(4) | 2 | 498 | 5 | 0.01 | 921 | 27 | 0.04 |
| anchor_batch(64) | 2 | 2058 | 536 | 0.37 * | 1177 | 255 | 0.31 * |
| authority::renew_issuer | 24 | 356 | 16 | 0.02 | 918 | 15 | 0.14 |
| authority::revoke_issuer | 2 | 311 | 10 | 0.05 | 963 | 7 | 0.01 |
| status_list::reinstate(1) | 24 | 379 | 3 | 0.00 | 926 | 30 | 0.17 |
| status_list::reinstate(16) | 24 | 804 | 3 | 0.02 | 926 | 70 | 0.21 |
| status_list::reinstate(4) | 24 | 464 | 3 | 0.01 | 925 | 41 | 0.16 |
| status_list::reinstate(64) | 24 | 2167 | 3 | 0.03 | 1454 | 21 | 0.10 |
| status_list::suspend(1) | 24 | 382 | 3 | 0.10 | 936 | 461 | 0.23 |
| status_list::suspend(16) | 24 | 804 | 2 | 0.02 | 927 | 37 | 0.21 |
| status_list::suspend(4) | 24 | 464 | 3 | 0.01 | 929 | 36 | 0.20 |
| status_list::suspend(64) | 24 | 2166 | 3 | 0.03 | 1442 | 107 | 0.15 |
| vc_anchor::reissue | 24 | 594 | 38 | 0.57 * | 929 | 307 | 0.23 |

## C2. 05-anchor-small: anchor_batch k nho tren don vi da co dai bit (f=0), moi chunk c

| k,c,f | n | gas trung vi | IQR | CV |
|---|---|---|---|---|
| k=1,c=0,f=0 | 10 | 485 | 66 | 0.72 * |
| k=1,c=1,f=0 | 2 | 655 | 1 | 0.00 |
| k=1,c=1,f=1 | 1 | 3346 | 0 | - |
| k=2,c=0,f=0 | 3 | 471 | 375 | 0.60 * |
| k=4,c=0,f=0 | 3 | 558 | 31 | 0.07 |
| k=8,c=0,f=0 | 2 | 1022 | 388 | 0.54 * |

## D. Phat hanh dau-cuoi theo k (ms): dung lo (ky tung VC, cay Merkle, niem phong) + anchor_batch (ky -> xac nhan) + POST /issuer/credentials (chi muc xong)

| k | n | dung lo p50 | anchor tx p50 | POST p50 | TONG p50 | TONG IQR | TONG CV |
|---|---|---|---|---|---|---|---|
| 1 | 10 | 20 | 952 | 554 | 1540 | 500 | 0.15 |
| 4 | 10 | 28 | 1156 | 597 | 1818 | 534 | 0.17 |
| 16 | 10 | 102 | 1163 | 784 | 1990 | 512 | 0.13 |
| 64 | 10 | 370 | 1468 | 1667 | 3493 | 163 | 0.05 |
| 256 | 10 | 1429 | 1462 | 4576 | 7522 | 302 | 0.09 |

## D2. Nhan qua hop thu mu: thay muc DAU / thay du (ms tu luc cap)

| k | n | muc dau p50 | IQR | CV | thay du p50 | IQR | CV | 2026-12-01 muc dau p50 (n) |
|---|---|---|---|---|---|---|---|---|
| 1 | 10 | 80 | 10 | 0.08 | 80 | 10 | 0.08 | 96 (5) |
| 4 | 10 | 84 | 9 | 0.11 | 88 | 8 | 0.10 | 97 (5) |
| 16 | 10 | 79 | 7 | 0.12 | 96 | 9 | 0.08 | 99 (5) |
| 64 | 30 | 454 | 693 | 0.68 * | 521 | 659 | 0.58 * | 89 (5) |
| 256 | 30 | 620 | 985 | 0.71 * | 857 | 966 | 0.51 * | 107 (5) |

## E. Xac minh ba nhom theo k (verifyPayload cua giao dien, qua fullnode that): tong (ms), mang (tru khoang nghi giua view), so view

| k | n | tong p50 | IQR | CV | mang p50 | IQR | CV | so view | view p50 RTT | 2026-12-01 tong p50 (n), so view |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 10 | 4090 | 80 | 0.02 | 2344 | 79 | 0.03 | 8 ({"get_root":1,"get_root_indices":1,"get_status_list":3,"has_active_did":2,"is_active_issuer":1}) | 251 | 3912 (5), 7 |
| 4 | 10 | 3410 | 27 | 0.01 | 1663 | 28 | 0.03 | 8 ({"get_root":1,"get_root_indices":1,"get_status_list":3,"has_active_did":2,"is_active_issuer":1}) | 245 | 3136 (5), 7 |
| 16 | 10 | 3495 | 153 | 0.09 | 1748 | 156 | 0.17 | 8 ({"get_root":1,"get_root_indices":1,"get_status_list":3,"has_active_did":2,"is_active_issuer":1}) | 247 | 2431 (5), 7 |
| 64 | 10 | 3429 | 159 | 0.05 | 1682 | 159 | 0.11 | 8 ({"get_root":1,"get_root_indices":1,"get_status_list":3,"has_active_did":2,"is_active_issuer":1}) | 246 | 3319 (5), 7 |
| 256 | 10 | 2891 | 105 | 0.02 | 1143 | 106 | 0.06 | 8 ({"get_root":1,"get_root_indices":1,"get_status_list":3,"has_active_did":2,"is_active_issuer":1}) | 245 | 2925 (5), 7 |

## F. live-check (Playwright, 12 luot, giao dien Vercel + Go Render + fullnode that)

| phep | n dat/n | trung vi (ms) | IQR | CV | ghi chu |
|---|---|---|---|---|---|
| 2.verify | 12/12 | 3749 | 530 | 0.10 | xac minh VC hop le (ngu canh MOI = lanh: tai bundle + 8 view) |
| 2.verify-warm | 12/12 | 2700 | 425 | 0.14 | xac minh lai sau reload (NONG: cache trinh duyet) |
| 4.chain-down | 12/12 | 3346 | 458 | 0.08 | chuoi khong tra loi => 'khong dat' |
| 2.login | 12/12 | 2526 | 520 | 0.11 | nhap vi + dang nhap ky nonce |
| 2.vault | 12/12 | 10016 | 706 | 0.09 | mo ket (doc + giai ma + tinh trang chuoi) |
| 2.present | 12/12 | 923 | 33 | 0.13 | tao ban trinh bay |

2026-12-01 (goi cu, cung cach do): xac minh n=10 trung vi 4972 ms (IQR 151); chain-down n=10 trung vi 1936 ms (IQR 83); so view trung vi 7.

Tong: 12 luot, 0 dong HONG, 1 loi/nhieu trong console/HTTP.

## G. Tuyen doc cong khai cua dich vu that (02-latency, N=30 x 10 luot): ms

| tuyen | n | nLanh | p50 | p95 | IQR | CV | loi | 429 |
|---|---|---|---|---|---|---|---|---|
| GET /did/resolve | 300 | 0 | 303.2 | 331.4 | 14.3 | 0.39 * | 0 | 0 |
| GET /health | 300 | 0 | 80.0 | 104.8 | 10.9 | 0.45 * | 0 | 0 |
| GET /ipfs/:cid | 300 | 0 | 78.9 | 93.3 | 10.5 | 0.12 | 0 | 0 |
| GET /status/:issuer/revocation | 300 | 0 | 79.4 | 542.7 | 11.5 | 1.29 * | 0 | 0 |
| GET /verify/share/:token | 300 | 0 | 119.1 | 140.4 | 17.3 | 0.13 | 0 | 0 |

(2026-12-01 khong co phan tuyen doc cong khai trong summary.json: khong so duoc.)

## H. Gateway Pinata cong khai thay CID (tu luc ghim xong): n=40, thay=40, p50=6028 ms, IQR=1867, CV=0.27; 2026-12-01: p50=23770 (n=20)
