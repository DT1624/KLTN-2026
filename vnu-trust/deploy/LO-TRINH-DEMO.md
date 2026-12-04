# Lộ trình dựng môi trường demo cho buổi bảo vệ

> Soạn 03/12/2026. **Chưa thực hiện bước nào.** Mọi bước có ghi giao dịch thật (publish, faucet, `move run`) là
> công khai, không lùi được, nên mỗi bước đó phải được duyệt riêng trước khi chạy.

## 0. Mục tiêu và nguyên tắc

Mục tiêu là có một môi trường demo **riêng, sạch, dựng lại được**:

- **Hợp đồng:** gói mới, root mới.
- **CSDL:** cơ sở dữ liệu mới.
- **Dữ liệu nền:** có sẵn, sinh tự động.
- **Tài khoản:** đăng nhập lại được, để người dùng và hội đồng tự vào xem.

Khi bảo vệ, người trình bày chỉ làm thêm vài thao tác ngắn theo kịch bản soạn trước (mục 6), không phải dựng từ đầu.

| Nguyên tắc | Cụ thể |
|---|---|
| Không xoá cái cũ | Gói đang dùng `0x162ce…4541e`, CSDL `vnu_trust` (dev) và CSDL Neon hiện tại giữ nguyên. Demo dùng tên, tệp cấu hình riêng; chuyển qua lại bằng cách đổi đường dẫn. |
| Tách khoá | Root của demo là một ví **mới** (`~/.vnu-trust-demo/`), không dùng khoá `~/.vnu-trust-deployer/`. Mất khoá demo chỉ mất môi trường demo. |
| Chỉ mạng thử nghiệm | Toàn bộ tài khoản demo là ví testnet, không bao giờ nạp tài sản thật. Nhờ vậy được phép chia sẻ thông tin đăng nhập cho hội đồng xem. |
| Mọi bước là lệnh hoặc script | Không thao tác tay trên giao diện để dựng dữ liệu nền; dựng lại được bằng cách chạy lại. |

## 1. Hợp đồng mới (gói demo)

1. **Tạo ví root demo** (ngoài repo):
   tạo thư mục `~/.vnu-trust-demo/` và chạy `movement init` trong đó với profile `demo-root`, trỏ tới
   `https://testnet.movementnetwork.xyz/v1`, giống cách đã làm cho ví gói thử ở `~/.vnu-trust-v2test/`
   (kiểm lại cờ bằng `movement init --help` trước khi chạy).
   - Khoá nằm trong `~/.vnu-trust-demo/.movement/config.yaml` (chmod 700).
   - Ghi địa chỉ vào `~/.vnu-trust-demo/README.md`.
2. **Nạp gas** cho ví root demo: faucet hoặc chuyển từ ví ngân hàng của bộ đo. Publish cần khoảng 0,5 MOVE; vận hành demo cần vài MOVE nữa.
3. **Tách cấu hình chuỗi** để không đè gói cũ:
   - `cp chain.env chain.env.goi-162ce` (bản lưu để quay lại).
   - `cp chain.env chain.demo.env`.
   - Mọi lệnh dưới đây chạy với `CHAIN_ENV_FILE=chain.demo.env`.
4. **Kiểm, mô phỏng, xuất bản:**
   - `CHAIN_ENV_FILE=chain.demo.env scripts/deploy.sh check`
   - `CHAIN_ENV_FILE=chain.demo.env scripts/deploy.sh simulate publish --key-file <tệp khoá demo>`
   - **dừng, duyệt**
   - `CHAIN_ENV_FILE=chain.demo.env scripts/deploy.sh publish --key-file <tệp khoá demo>`

   Kết quả: `CONTRACT_ADDRESS` mới được ghi vào `chain.demo.env`, root_admin là ví root demo.
5. **Kiểm sau xuất bản** (không ghi):
   - `scripts/deploy.sh verify --object <địa chỉ mới>`
   - `CONTRACT_ADDRESS=<địa chỉ mới> node frontend/scripts/chain-probe.mjs`

## 2. CSDL mới

**Cục bộ:** tạo CSDL riêng trong container sẵn có, không đụng `vnu_trust`:

```bash
docker exec vnu_trust_postgres createdb -U vnu_trust vnu_trust_demo
docker exec -i vnu_trust_postgres psql -U vnu_trust -d vnu_trust_demo < db/schema.sql
```

**Trên host:**
- Tạo một **branch mới** trên Neon tên `demo` (không xoá branch đang dùng).
- Áp schema bằng `deploy/init-db.sh` trỏ tới URL của branch đó. Bước này ghi vào Neon nên cần duyệt.

**Trỏ dịch vụ sang CSDL và gói demo** (các tệp `.env` thuộc vùng cấm, người dùng tự đổi hoặc duyệt):
- `backend-go/.env`: `DATABASE_URL=…/vnu_trust_demo`, `CONTRACT_ADDRESS=<gói demo>`.
- `frontend/.env`: `VITE_CONTRACT_ADDRESS=<gói demo>`.
- Trên host: tạo dịch vụ Render và dự án Vercel **riêng** cho demo (hoặc một preview deployment), đặt biến môi trường như trên. Như vậy bản đang chạy không bị ảnh hưởng.

**Quay lại cấu hình cũ:** chép lại `chain.env.goi-162ce` thành `chain.env`, chạy `scripts/sync-chain-env.sh`, rồi trả `DATABASE_URL` cũ.

## 3. Tài khoản demo đăng nhập lại được

**Vấn đề.** Ví tạo trên giao diện chỉ nằm trong trình duyệt đã tạo nó: khoá được mã hoá bằng mật khẩu trong IndexedDB. Ví do script đo tạo chỉ lưu khoá hex thô trong `~/.vnu-trust-live/wallets.json`. Cả hai đều không tiện chia sẻ.

**Cách làm.** Mỗi tài khoản demo sinh từ **cụm 12 từ BIP-39**: giao diện đã có "Khôi phục ví từ 12 từ" (`restoreFromMnemonic`) và "Nhập khoá riêng". Người xem mở trang, chọn khôi phục, dán 12 từ và đặt mật khẩu bất kỳ, là vào đúng tài khoản đó.

**Script cần viết:** `scripts/demo/01-accounts.mjs`, dựa trên `scripts/live-eval/lib.mjs`. Script này:

1. Sinh cụm 12 từ cho từng vai.
2. Dẫn xuất địa chỉ theo đúng đường dẫn của ví (`previewFromMnemonic`).
3. Nạp gas từ ví root demo.
4. Đăng ký DID và ghim DID Document.
5. Gọi `/did/save`.
6. Ghi **bảng tài khoản**.

Đề xuất bộ tài khoản:

| Vai | Số lượng | Ghi chú |
|---|---|---|
| Root | 1 | Ví root demo ở mục 1. Chỉ dùng CLI, không đưa lên giao diện |
| Quản trị viên | 2 | QTV1 dùng khi demo; QTV2 để minh hoạ thu hồi quản trị viên |
| Đơn vị cấp | 3 | "Trường ĐH Công nghệ" (mặt nạ cử nhân + thạc sĩ + bảng điểm + bit uỷ quyền), "Khoa CNTT" (cấp dưới, chỉ cử nhân), "Trường ĐH KHTN" |
| Người học | 5 | SV1–SV5 |
| Bên xác minh | 2 | "Nhà tuyển dụng A" (có ví để lưu lịch sử); một vai xác minh ẩn danh thì không cần ví |

Các thao tác chỉ root làm được (grant_admin, phê duyệt đơn vị cấp đầu tiên) dùng cơ chế sẵn có của bộ đo: script ghi `root-plan.jsonl`, người dùng chạy `root-ops.sh` với profile `demo-root`, script kiểm lại từng giao dịch trên chuỗi.

**Bảng tài khoản** có hai bản:
- `~/.vnu-trust-demo/accounts.md` (chmod 600, ngoài repo): đủ 12 từ, địa chỉ, DID, vai trò, mật khẩu gợi ý.
- `deploy/demo/TAI-KHOAN-DEMO.md` (có thể đưa hội đồng): **chỉ địa chỉ và vai trò**. Cụm 12 từ đưa trực tiếp (in giấy hoặc gửi riêng) cho người cần vào xem, không commit vào git.

**Lưu ý về két văn bằng.** Két nằm trong trình duyệt. Người khôi phục ví người học ở máy khác sẽ thấy két rỗng, cho tới khi:
- (a) phong bì còn trong hộp thư (chưa xác nhận nhận); hoặc
- (b) được nhập tệp sao lưu két.

Với tài khoản dành cho người xem, script **không gửi xác nhận nhận** (để phong bì còn trên hộp thư), hoặc xuất kèm **tệp sao lưu két**: `~/.vnu-trust-demo/vault-SVx.json`, đã mã hoá theo khoá của ví, an toàn để gửi kèm 12 từ.

## 4. Dữ liệu nền sinh tự động

**Script cần viết:** `scripts/demo/02-seed.mjs`, chạy sau mục 3, dùng lại các hàm của `scripts/live-eval/lib.mjs`. Script tạo trạng thái "đã vận hành một thời gian":

1. QTV1 phê duyệt "Trường ĐH KHTN"; "Trường ĐH Công nghệ" uỷ quyền cho "Khoa CNTT".
2. Đơn vị cấp neo vài lô: lô 4 văn bằng cử nhân cho SV1–SV4, lô 1 thạc sĩ cho SV5, lô 16 văn bằng giả lập "đợt tốt nghiệp" cho các địa chỉ phụ.
3. Tạo sẵn các trạng thái để demo:
   - một văn bằng **đã thu hồi** (SV3);
   - một văn bằng **đang tạm ngưng** (SV4);
   - một đơn vị cấp **bị tạm ngưng sau khi cấp** (văn bằng vẫn hợp lệ, có cảnh báo).
4. Tạo sẵn **liên kết chia sẻ** cho từng tình huống: hợp lệ, đã thu hồi, tạm ngưng, giả mạo (nội dung sửa sau khi ký).

   Liên kết giả mạo được dựng ngay trong script bằng cách sửa một trường rồi tự ký lại, giống lớp T2 của ma trận giả mạo. Ghi tất cả vào `~/.vnu-trust-demo/links.md`.
5. **Số liệu kèm theo** (tuỳ chọn): chạy `scripts/live-eval/02-latency.mjs` và một lượt `01-round.mjs` với `CONTRACT_ADDRESS` và `API_BASE` của demo.
   - Kết quả ghi vào `eval-live/demo-<ngày>/`, **tách khỏi** số liệu của khoá luận.
   - Dùng để trả lời câu hỏi "chạy thật bao lâu, tốn bao nhiêu gas" ngay trên môi trường demo.
   - Chỉ chạy một phiên đo hoặc thăm dò chuỗi tại một thời điểm: nút công khai giới hạn tần suất.

Mọi bước ghi nhật ký vào `~/.vnu-trust-demo/seed-log.json` (chỉ địa chỉ và mã giao dịch, không khoá). Chạy lại script phải nhận ra phần đã có và bỏ qua, không tạo trùng.

## 5. Kiểm tra trước buổi bảo vệ (một ngày trước)

| Kiểm | Cách | Đạt khi |
|---|---|---|
| Gói demo đúng | `deploy.sh verify --object <gói demo>` | root_admin là ví demo, đủ 4 mô-đun |
| Dịch vụ, CSDL | `curl <API demo>/health` | `verifyOnChain=true`, đúng `CONTRACT_ADDRESS` |
| Đăng nhập lại | Trên một trình duyệt sạch (cửa sổ ẩn danh), khôi phục SV1 và QTV1 bằng 12 từ | Thấy đúng vai trò; két của SV1 có văn bằng |
| Liên kết | Mở từng liên kết ở `links.md` | Đúng kết luận: hợp lệ, thu hồi, tạm ngưng, giả mạo |
| Số dư gas | `scripts/live-eval/00-prepare.mjs` (chế độ info) trỏ vào demo | Mỗi ví thao tác trực tiếp có ≥ 0,5 MOVE |
| Dự phòng | Ảnh chụp `images/ui-live/`, video quay màn hình kịch bản ở mục 6 | Có sẵn trên máy trình bày, không cần mạng |

## 6. Kịch bản demo trực tiếp (khoảng 6–8 phút)

Mỗi vai mở trong một hồ sơ trình duyệt riêng (Chrome profile), đã khôi phục ví từ trước để không mất thời gian nhập 12 từ.

| Bước | Vai | Thao tác | Điều cần chỉ cho hội đồng |
|---|---|---|---|
| 1 | Quản trị viên (QTV1) | Mở "Đơn vị cấp", phê duyệt một đơn vị mới với phạm vi "Cử nhân", hạn 1 năm; ký | Ví tự ký; cột "Trên chuỗi" cập nhật từ hợp đồng, không từ CSDL |
| 2 | Khoa CNTT | Thử cấp bằng **thạc sĩ** (ngoài phạm vi) | Hợp đồng từ chối, giao diện báo đúng lý do (mô phỏng giao dịch trước khi ký) |
| 3 | Khoa CNTT | Cấp lô 2 văn bằng **cử nhân** cho SV1, SV2; ký một lần | Một giao dịch neo một gốc Merkle; trên chuỗi không có tên người nhận (mở giao dịch trên explorer) |
| 4 | SV1 | Mở két, nhận văn bằng mới, tạo liên kết chia sẻ 1 giờ | Hộp thư mù: dịch vụ không biết SV1 là người nhận |
| 5 | Nhà tuyển dụng | Mở liên kết (không cần ví) | Kết luận **hợp lệ** kèm ba nhóm phép kiểm, chạy trong trình duyệt |
| 6 | Khoa CNTT | Thu hồi văn bằng của SV1 | Một giao dịch lật bit |
| 7 | Nhà tuyển dụng | Tải lại liên kết | **Không hợp lệ**: chỉ phép "chưa bị thu hồi" hỏng, chữ ký vẫn đúng |
| 8 | (chuẩn bị sẵn) | Mở liên kết **giả mạo** trong `links.md` | Bị từ chối ở nhóm toàn vẹn: lá không còn dẫn tới gốc |

Nếu còn thời gian: tắt mạng hoặc chặn nút đầy đủ (DevTools → chặn `movementnetwork.xyz`) rồi xác minh lại. Kết quả là "chưa xác minh được", không phải "hợp lệ".

**Nếu sự cố:**
- Nút công khai trả 429 hoặc chậm: chờ 30 giây rồi thử lại.
- Nếu vẫn lỗi: chuyển sang video, hoặc ảnh ở Phụ lục A của khoá luận.
- Không sửa cấu hình trong lúc trình bày.

## 7. Việc cần làm và ước lượng

| Việc | Ai, cách | Ước lượng |
|---|---|---|
| Ví root demo, nạp gas, publish gói demo | Người dùng chạy lệnh (giao dịch thật, cần duyệt) | 30 phút |
| CSDL `vnu_trust_demo`, branch Neon `demo`, dịch vụ Render/Vercel riêng | Người dùng hoặc làm theo duyệt (đụng host) | 1 giờ |
| Viết `scripts/demo/01-accounts.mjs`, `02-seed.mjs` (dùng lại `live-eval/lib.mjs`), thêm chế độ "không ack" và xuất tệp sao lưu két | Phiên làm việc trong `vnu-trust/` (có test với nút đầy đủ giả trước khi chạy thật) | 3–4 giờ |
| Chạy dựng dữ liệu nền trên chuỗi thật, có các bước root | Người dùng duyệt, chạy `root-ops.sh` | 1 giờ |
| Diễn tập kịch bản mục 6, quay video dự phòng | Người dùng | 1 giờ |

Tổng: khoảng một ngày làm việc. Nên làm **sau** khi chốt các sửa đổi mã của đợt phản biện (A1–A3, B1 trong
`KLTN_TranAnhDuong_22028334/review/report.md`), để demo chạy đúng phiên bản sẽ trình bày.
