# Phân tích tính năng nâng cao (24/12/2026)

Tài liệu để đọc lại và chọn, **chưa triển khai mục nào**. Dựa trên mã ở commit `5c03f61` và tình trạng các chuẩn tra ngày 24/12/2026.
Cỡ việc: S = một chỗ, ít tệp · M = nhiều tệp, cả giao diện lẫn ca kiểm · L = thêm giao thức hoặc định dạng · XL = nghiên cứu, kết quả chưa chắc.
Chỗ ghi **[cần đo]** hoặc **[cần thử]** là chưa có bằng chứng, phải kiểm trước khi cam kết.

## 0. Bảng chọn nhanh

| Mã | Tính năng | Cỡ | Sửa hợp đồng | Thêm bảng / tuyến API | Được gì |
|---|---|---|---|---|---|
| A1 | Tự phát hiện lô bằng lạ | M | không | 1 bảng, 2 tuyến | Biết sớm khi khoá đơn vị cấp bị lộ |
| A2 | Đối chiếu nhiều nút chuỗi | S–M | không | không | Một nút nói dối không lừa được bộ xác minh |
| A3 | Hai người duyệt khi cấp | M hoặc L | **mức chặt: có** | 1 bảng, 4 tuyến | Lộ một khoá chưa đủ để cấp bằng giả |
| B1 | Ngưỡng GPA, mở từng học phần | S–M | không | không | Chứng minh "GPA từ 3,2" không lộ điểm |
| B2 | Xác minh hàng loạt | S–M | không | không | Nhà tuyển dụng kiểm nhiều hồ sơ một lần |
| B3 | Xác minh khi mất mạng | M | không | không | Kiểm được ở nơi không có mạng, ghi rõ mốc dữ liệu |
| B4 | Khôi phục ví qua người tin cậy | M | không | dùng hộp mù | Mất 12 từ vẫn lấy lại được ví |
| B5 | Trường trả phí hộ | M | không | 1–2 tuyến | Người học không cần giữ APT |
| C1 | Ví ngoài (OpenID4VCI/VP) | L–XL | không | nhiều | Văn bằng nằm được trong ví chuẩn quốc tế |
| C2 | Bằng chứng không tri thức | M (bước 1) → XL | không ở bước 1–2 | bước 1: không | Chứng minh mức điểm bất kỳ, tiến tới không bị theo dấu |
| C3 | Chữ ký chống lượng tử | M–L | không | có thể 1 cột | Văn bằng còn giá trị vài chục năm |

> **Đính chính so với lần trao đổi trước:** tôi từng nói nhóm A, B không cần sửa hợp đồng. Với A3 điều đó chỉ đúng ở mức nhẹ (ràng buộc trong
> ứng dụng). Muốn kẻ cầm một khoá thật sự không cấp được thì phải nâng cấp gói, qua hội đồng 3/5.

**Thứ tự đề xuất**
1. Đợt 1: A2 → A1 → B1. Không sửa hợp đồng, mỗi mục kiểm được riêng.
2. Đợt 2: **C2 bước 1** (không tri thức cho GPA). Đây là không tri thức thật, vừa sức, hợp làm điểm nhấn; thay được phần ngưỡng cố định của B1.
3. Đợt 3: B2, B4, hoặc C1 bước 1, tuỳ mục tiêu là người dùng hay chuẩn quốc tế.
4. Chỉ làm khi có nhu cầu rõ: A3 mức chặt, B5, C2 bước 2–3, C3.

## 1. Những điểm của hệ thống hiện tại chi phối mọi lựa chọn

- Dịch vụ **không giữ khoá và không biết người nhận**; đơn vị cấp ký trong trình duyệt. Chuẩn nào giả định "máy chủ cấp tự ký ngay" đều vướng.
- Văn bằng: W3C VC 2.0, chữ ký `eddsa-jcs-2022` (Ed25519), thuộc tính giấu bằng `SHA3-256(nhãn ‖ 0x00 ‖ JCS([muối, tên, giá trị]))`.
- Lá Merkle là băm nội dung; chuỗi chỉ có gốc lô, dải chỉ số và bit trạng thái.
- Trình duyệt chỉ hỏi **một** nút (`CHAIN.fullnode`), tối đa 3 lời gọi đồng thời; nút công khai trả 429 khi hỏi dồn.
- Bất biến băm dùng chung Go và TypeScript, có vector chung. Đổi định dạng văn bằng thì **sửa cả hai bên** và giữ đọc được văn bằng cũ.

---

## A1. Tự phát hiện lô bằng lạ

**Lỗ hổng.** Kẻ có khoá đơn vị cấp gọi thẳng `anchor_batch`, không qua dịch vụ. Lô giả đó hợp lệ trên chuỗi. Nút "Đối soát" hiện tại
(`backend-go/internal/handlers/admin.go:165`, `AdminReconcile`) chỉ đi từ CSDL ra chuỗi (bản ghi đã biết còn khớp không), nên **không bao giờ
thấy lô mà CSDL không có**.

**Cách làm.** Đi chiều ngược lại, từ chuỗi về CSDL:
1. Với mỗi đơn vị cấp, đọc `status_list::next_index(issuer)`: tổng số chỉ số đã dùng trên chuỗi.
2. So với tổng `count` của các lô trong `vc_batches`. Chuỗi lớn hơn CSDL ⇒ có lô dịch vụ không biết.
3. Tìm đúng lô: duyệt giao dịch của chính tài khoản đơn vị cấp (`/accounts/{địa chỉ}/transactions`), lấy sự kiện `VCBatchAnchoredEvent`, bỏ gốc đã biết.
   Lô do `reissue` cũng phát sự kiện này nên không lọt.
4. Chờ 15 phút trước khi báo: lô vừa neo có thể đang được tải chỉ mục lên.
5. Ghi bảng `chain_alerts(root, issuer, tx_hash, first_seen, state, note)`; trang quản trị và trang đơn vị cấp hiện dải cảnh báo.

**Lớp thứ hai, trong trình duyệt đơn vị cấp.** Kẻ gian cũng có thể cấp qua đúng giao diện, khi đó CSDL có đủ lô. Két đơn vị cấp (`vaultIssued`) nhớ mọi
lô cấp từ máy này, nên mỗi lần đăng nhập thì so với `vc_batches` và hỏi: "Có N lô không cấp từ thiết bị này. Có phải bạn không?".

**Khi báo động:** nút đi thẳng tới việc đã có sẵn: tạm ngưng đơn vị, mở cửa sổ bất tín nhiệm, trình hội đồng thu hồi lô.

**Chỗ sửa:** `backend-go/internal/chain/events.go`, `views.go`, `services/` (tệp mới), `router.go`, `db/schema.sql` + migration; `pages/admin`, `Issuer.tsx`.

**Rủi ro.** 429 nếu hỏi từng đơn vị: phải gọi gộp hoặc giãn nhịp, có ca kiểm đếm lời gọi. Dịch vụ ngủ hoặc khởi động lại thì chậm phát hiện: quét ngay khi
khởi động. Đây là **phát hiện**, không phải ngăn chặn.

**Xong khi:** neo lô bằng lệnh trực tiếp, không qua dịch vụ ⇒ cảnh báo hiện đúng gốc và giao dịch; lô bình thường không báo nhầm kể cả khi tải chỉ mục chậm;
chuỗi lỗi ⇒ "chưa quét được", không phải "không có gì lạ".

## A2. Đối chiếu nhiều nút chuỗi

**Lỗ hổng.** Bộ xác minh tin mọi câu trả lời của một nút. Nút bị chiếm có thể trả "gốc đã neo, chưa thu hồi" cho văn bằng giả.

**Cách làm**
1. Thêm `VITE_CHAIN_FULLNODES` (danh sách). Nút phụ phải thuộc **nhà cung cấp khác**; hai địa chỉ của cùng một nơi không tăng an toàn.
2. Chỉ đối chiếu lời gọi quyết định kết luận: gói `get_verify_bundle`, dải bit trạng thái, khoá đơn vị cấp. Không nhân đôi mọi lời gọi.
3. Hai nút lệch nhau vì trễ khối là bình thường. Hỏi lại cả hai ở **cùng phiên bản sổ cái** (tham số `ledger_version` của lời gọi đọc), lấy bản nhỏ hơn.
4. Luật kết luận:

| Nút chính | Nút phụ | Kết quả |
|---|---|---|
| Đạt | Đạt | Đạt, ghi "hai nguồn xác nhận" |
| Đạt | Không trả lời | Đạt, ghi rõ "một nguồn" |
| Đạt | Không đạt (cùng phiên bản) | **Chưa kiểm được**, nêu hai nguồn lệch nhau |
| Không trả lời | Đạt | Đạt, ghi rõ "một nguồn" |

**Chỗ sửa:** `node()`/`view()` trong `chain.ts`, `chainViews()` trong `verify.ts`, thêm mã phép kiểm trong `checks.ts` và câu Anh trong `verifyEn.ts`.

**Nút nào** (thử đọc testnet từ máy ngày 24/12/2026):

| Nút | Kết quả |
|---|---|
| `api.testnet.aptoslabs.com`, `fullnode.testnet.aptoslabs.com` (Aptos Labs) | Đọc được, nhưng cùng một nhà: chỉ tính là một nguồn |
| `aptos-testnet.g.alchemy.com` (Alchemy) | Đọc được, đúng chain id 2, cho gọi từ trình duyệt, giữ lịch sử từ khối 0. Cần khoá riêng (lần thử dùng khoá `demo`) |
| `aptos-testnet.nodit.io` (Nodit) | Có nút, đòi khoá (401) |
| Ankr | Từ chối khi không có khoá hợp lệ (403) |
| dRPC, BlastAPI, PublicNode, Tatum, BlockPI | Địa chỉ đoán thử không dùng được |

Chọn **Alchemy** trước, Nodit dự phòng. Phương án độc lập nhất là tự chạy một nút, tốn máy chủ riêng.

**Rủi ro.** Khoá API đưa lên giao diện là công khai: phải giới hạn theo tên miền, hoặc chỉ cho dịch vụ dùng (khi đó phải tin dịch vụ) **[cần thử]**. Mức mạnh hơn
là tự kiểm bằng chứng trạng thái của chuỗi trong trình duyệt, cỡ L, để sau.

**Xong khi:** nút giả nói dối từng trường (gốc, bit thu hồi, khoá) đều ra "chưa kiểm được"; nút phụ chết không làm hỏng xác minh; đột biến "bỏ so lệch" bị bắt.

## A3. Hai người duyệt khi cấp bằng

**Mục tiêu.** Cán bộ soạn danh sách, lãnh đạo duyệt rồi mới thành văn bằng.

| Mức | Cách | Chống được | Giá |
|---|---|---|---|
| Nhẹ | Cán bộ soạn, niêm phong bản nháp cho lãnh đạo qua hộp mù; lãnh đạo xem, ký, neo | Nhập sai, làm vượt quyền trong ứng dụng | M, không sửa hợp đồng |
| Chặt | Thêm module `issue_policy`: đơn vị bật "cần duyệt"; `propose_batch` rồi người thứ hai `approve_batch` mới neo | **Lộ một khoá** | L, nâng cấp gói |

**Vì sao không dùng luôn tài khoản đa chữ ký làm đơn vị cấp?** Hợp đồng nhận được, nhưng văn bằng cần một khoá Ed25519 ký, và bộ xác minh buộc khoá đó khớp địa chỉ
đơn vị cấp. Tài khoản đa chữ ký không có khoá riêng, nên phải sửa cả mô hình khoá, DID lẫn bộ xác minh.

**Mức chặt cần:** sửa thân `anchor_batch` và `reissue` để từ chối khi đơn vị đã bật chính sách (nếu quên `reissue` thì vẫn còn cửa cấp một văn bằng). Chữ ký hàm giữ nguyên nên
nâng cấp `compatible` được về nguyên tắc **[cần thử]**. Tắt chính sách phải cần cả hai người, nếu không kẻ cầm một khoá tự tắt. `start` phải bằng `next_index` lúc
neo, nên hai đề xuất chờ cùng lúc sẽ đụng nhau: giữ chỗ chỉ số khi đề xuất, có hạn huỷ.

**Đề xuất:** làm mức nhẹ trước nếu cần cho quy trình; chỉ làm mức chặt khi đã có lý do khác để nâng cấp gói.

---

## B1. Ngưỡng GPA và mở từng học phần

**Ngưỡng GPA.** Lặp lại cách của `classificationThresholds` (`catalog.ts:38`): khi cấp bảng điểm, thêm đủ các mục `vnu:gpaGte200`, `250`, `320`, `360` (GPA × 100), giá trị
`true`/`false`. **Luôn đủ mọi mục kể cả `false`**, nếu không thì đếm số băm là biết điểm. Bộ xét `conditionHolds` thêm điều kiện `gpa`. Mốc điểm phải lấy từ quy chế
đang dùng và chốt với người dùng trước.

- So sánh bằng số nguyên (× 100), không dùng số thực. GPA nhập sai dạng ⇒ không tạo mục nào, không đoán.
- `vnu:gpa` đang là chuỗi tự do. Cần quy về một dạng ("3.2", "3,20" là một) và biết thang điểm 4 hay 10.
- `isComplete` trong `requestMatch.ts` đếm số thuộc tính tối thiểu: thêm mục thì phải kiểm lại phép này.

**Mở từng học phần.** Hiện `vnu:courses` là **một** mục, mở là lộ hết. Tách mỗi môn một mục thì vướng trần `MAX_ATTRIBUTES = 64` (Go và TypeScript cùng kiểm) và lộ số môn.
Cách nên chọn: một mục `vnu:coursesRoot` là gốc cây Merkle con, mỗi môn một lá có muối, chèn lá giả cho đủ 128. Người học đưa lá + đường dẫn của các môn muốn mở.
Đây là định dạng mới ở cả hai ngôn ngữ, nên tách thành việc riêng sau phần GPA.

**Giới hạn phải ghi rõ:** văn bằng đã cấp không thêm được; hỏi nhiều ngưỡng thì khoanh được điểm. Muốn ngưỡng **bất kỳ** thì dùng C2 bước 1.

**Xong khi:** số băm bằng nhau ở mọi mức GPA; biên đúng 3,20; trả lời không chứa `vnu:gpa`; đột biến "bỏ mục `false`" và "`>=` thành `>`" bị bắt.

## B2. Xác minh hàng loạt

`verifyMany` (`verify.ts:960`) đã xác minh nhiều bản trình bày dùng chung một bộ đọc chuỗi. Còn thiếu giao diện:
- Dán nhiều liên kết hoặc nạp tệp CSV/Excel có cột liên kết (dùng lại `csvImport.ts`, `xlsx.ts`); bảng kết quả hiện dần từng dòng; xuất CSV.
- Ba trạng thái tách bạch: đạt, không đạt, **chưa kiểm được**. Nút "Kiểm lại" chỉ chạy lại nhóm thứ ba.
- Trần 200 dòng một lượt, đọc kho chia sẻ có giãn nhịp để không đụng hạn mức của dịch vụ.
- Ô CSV bắt đầu bằng `= + - @` phải vô hiệu hoá (chống chèn công thức). Tệp xuất có dữ liệu cá nhân: cảnh báo trước khi tải.

Bước mở rộng: đóng gói `verify.ts` thành thư viện cho hệ thống nhân sự nhúng vào. Chỉ làm khi có người dùng thật.

**Xong khi:** số lời gọi chuỗi không tăng theo số văn bằng cùng lô (ca đếm lời gọi); một liên kết hỏng không ảnh hưởng dòng khác.

## B3. Xác minh khi mất mạng

**Đã có:** danh sách trạng thái do đơn vị cấp ký, hạn 14 ngày (`statusListDoc.ts`). **Chưa có:** cách mở trang khi không có mạng và ảnh chụp dữ liệu tin cậy.

1. Service worker lưu vỏ ứng dụng.
2. Nút "Chuẩn bị dùng ngoại tuyến": khi còn mạng, lưu cho các đơn vị cấp đã chọn: khoá, vai trò, dải bit trạng thái, cửa sổ bất tín nhiệm, thời điểm lấy.
3. Ngoại tuyến: kiểm chữ ký, thuộc tính, chữ ký người trình bày. Gốc Merkle chưa có trong ảnh chụp ⇒ "chưa kiểm được".
4. Kết luận riêng: **"Đúng tính tới 08:00 ngày …"**, màu vàng, không bao giờ dùng câu "Văn bằng thật". Quá hạn cấu hình thì hạ thành "chưa kiểm được".

**Bẫy:** văn bằng phải đến bằng QR hoặc tệp vì liên kết chia sẻ cần mạng; QR có giới hạn dung lượng (`qrShare.ts`). Service worker giữ bản giao diện cũ sau khi
triển khai: cần cơ chế báo có bản mới. Đồng hồ máy sai làm sai phép kiểm hạn.

## B4. Khôi phục ví qua người tin cậy

**Cách làm.** Chia entropy của 12 từ thành 3 mảnh theo Shamir trên GF(256), cần 2 mảnh. Mỗi mảnh kèm địa chỉ ví, số thứ tự, mã bộ chia, mã kiểm; niêm phong bằng khoá mã hoá của
người giữ (dùng lại `vcCrypto.ts`). Gửi qua hộp mù hoặc in QR.

**Khôi phục:** máy mới tạo khoá tạm, hiện mã; người giữ đối chiếu mã **qua gọi điện hoặc gặp mặt** rồi niêm phong lại mảnh cho khoá tạm; đủ 2 mảnh thì dựng 12 từ và **buộc so địa chỉ**.

**Phải nói thẳng với người dùng**
- Hai người giữ thông đồng là lấy được ví. Đổi khoá (`key_history`) xong thì mảnh cũ hết tác dụng, phải chia lại; giao diện cần nhắc.
- Chỉ lấy lại **khoá**. Văn bằng trong két cần tệp sao lưu riêng, hoặc bản giữ hộ còn hạn, hoặc nhờ đơn vị cấp gửi lại.
- Dịch vụ không được biết ai giữ mảnh cho ai.

**Rủi ro:** tự viết Shamir dễ sai (hệ số ngẫu nhiên, bảng nhân). Dùng thư viện đã được rà soát, đối chiếu vector độc lập.
**Xong khi:** mọi cặp 2/3 khôi phục được; 1 mảnh không cho biết gì; mảnh của hai bộ chia khác nhau bị từ chối; mảnh sửa một byte bị báo.

## B5. Trường trả phí hộ

**Hiện tại:** vòi gửi 0,3 APT cho ví rồi người học tự trả. **Cách mới:** giao dịch có người trả phí của Aptos; người học vẫn là người ký, hợp đồng không phân biệt được nên không phải sửa.

Luồng: ví dựng giao dịch với địa chỉ người trả phí `0x0` → ký → gửi dịch vụ → dịch vụ kiểm rồi ký phần trả phí → gửi chuỗi. Theo tài liệu Aptos, từ framework 1.8 người gửi được để
`0x0` và chỉ người trả phí phải ký với địa chỉ thật.

**Chỗ khó nhất:** `signingMessage` trong `bcs.ts` tự dựng lại từng byte để so với nút (chống nút tráo giao dịch). Phải viết thêm dạng `RawTransactionWithData` có người trả phí,
đối chiếu với SDK chính thức **chỉ trong ca kiểm**, không đưa SDK vào giao diện.

**Chống lạm dụng:** danh sách trắng hàm (`register_did`, `update_did`, đổi khoá), trần gas, hạn 60 giây, hạn mức theo ví như `gas_drips`, trần chi mỗi ngày. Không trả hộ giao dịch cấp bằng.

**Đánh giá:** testnet miễn phí nên lợi ích hiện tại nhỏ. Đáng làm nếu lên mạng chính.

---

## C1. Ví ngoài theo chuẩn: OpenID4VCI, OpenID4VP, SD-JWT VC

### Tình trạng chuẩn (tra 24/12/2026)
- OpenID4VP 1.0: bản cuối, 09/07/2025. OpenID4VCI 1.0: bản cuối, 16/09/2025. HAIP 1.0 (hồ sơ tương thích mức cao): bản cuối, 12/2025.
- Bộ kiểm hợp chuẩn cho cả ba mở cho tự chứng nhận từ 07/08/2026.
- SD-JWT là RFC 9901. **SD-JWT VC chưa là RFC**: bản nháp 28 (02/12/2026), đang trong hàng đợi biên tập.

### Vì sao không nối thẳng được

| | VNU-Trust | Hệ ví ngoài thường dùng |
|---|---|---|
| Định dạng | VC 2.0 + Data Integrity | SD-JWT VC (`dc+sd-jwt`) hoặc mdoc |
| Chữ ký | Ed25519 | P-256 (ES256) |
| Giấu thuộc tính | SHA3-256 + JCS | SHA-256 trên chuỗi base64url |
| Gốc tin cậy | vai trò trên chuỗi | chứng thư X.509 hoặc danh sách tin cậy |
| Trạng thái | dải bit trên chuỗi | Token Status List |
| Lúc cấp | đơn vị cấp ký trước, đẩy vào hộp mù | ví tới lấy, chứng minh giữ khoá, máy chủ trả ngay |

⇒ Phải cấp **thêm một văn bằng song song** dạng SD-JWT VC. Không thay văn bằng hiện có và không chuyển đổi được văn bằng cũ mà không ký lại.

### Thiết kế đề xuất
**Khoá.** Đơn vị cấp dẫn thêm khoá P-256 từ cùng hạt giống (HKDF, nhãn riêng), công bố trong tài liệu DID đã neo băm. Khoá mới không cần sửa hợp đồng.

**Nối với chuỗi.** Lá Merkle = SHA3-256 của JWT do đơn vị cấp ký, chiếm **một chỉ số riêng**. Đường dẫn Merkle không nằm trong JWT được (gốc có sau chữ ký) nên cấp qua một
điểm tra theo băm. Thu hồi phải lật **cả hai** chỉ số trong một giao dịch (`revoke_many`); quên một là văn bằng đã thu hồi vẫn sống trong ví ngoài.
Mỗi văn bằng kép tốn hai chỉ số, tức trần 131.072 của đơn vị cấp còn một nửa.

**Cấp (OpenID4VCI) mà dịch vụ vẫn không giữ khoá.** Dùng mã cấp trước và **cấp trễ** (deferred issuance):
1. Đơn vị cấp tạo lời mời, người học quét QR bằng ví ngoài.
2. Ví đổi mã lấy thẻ truy cập, gửi bằng chứng giữ khoá và khoá để mã hoá phản hồi.
3. Dịch vụ xếp yêu cầu vào hàng chờ, trả mã giao dịch.
4. Trình duyệt đơn vị cấp lấy hàng chờ, **tự kiểm bằng chứng giữ khoá**, ký, neo lô, mã hoá phản hồi cho ví.
5. Ví hỏi lại và nhận bản mã. Dịch vụ không đọc được nội dung, nhưng **thấy khoá công khai và địa chỉ mạng của ví**: kém riêng tư hơn hộp mù hiện tại, phải ghi rõ.

**Xác minh (OpenID4VP).** Trang yêu cầu xác minh phát thêm yêu cầu chuẩn (truy vấn DCQL, `direct_post.jwt`). Bản trả lời mã hoá rơi vào hộp mù giống `vp_requests`.
Trình duyệt bên hỏi giải mã, kiểm SD-JWT, chữ ký gắn khoá, rồi hỏi chuỗi. Điều kiện hiện có đổi sang DCQL được một phần; ngưỡng xếp loại và GPA phải là thuộc tính boolean như B1.

### Chia bước

| Bước | Việc | Cỡ | Dừng ở đây được gì |
|---|---|---|---|
| E0 | Dựng và kiểm SD-JWT VC trong trình duyệt, vector đối chiếu thư viện độc lập | M | Có định dạng thứ hai, chưa cần giao thức |
| E1 | OpenID4VCI cấp trễ, thử với **một** ví mã nguồn mở | L | Văn bằng vào được ví ngoài |
| E2 | OpenID4VP phía bên hỏi | L | Nhận hồ sơ từ ví ngoài |
| E3 | Chạy bộ kiểm hợp chuẩn, HAIP | L | Được nói "tương thích" |

**Rủi ro lớn nhất**
- **Tin cậy, không phải mã:** ví theo HAIP nhận diện đơn vị cấp bằng chứng thư X.509. Không có chứng thư được tin thì ví có thể hiện "không rõ đơn vị cấp" hoặc từ chối. Phải thử E1 với ví cụ
  thể trước khi hứa **[cần thử]**.
- Ví ngoài không hiểu gốc Merkle hay cửa sổ bất tín nhiệm; bên xác minh thứ ba chỉ thấy chữ ký và danh sách trạng thái.
- Tăng mạnh bề mặt tấn công công khai: mã mời, thẻ truy cập, SSRF khi tải siêu dữ liệu.

**Điểm quyết định:** làm E0 và thử tay một ví ở E1. Ví từ chối vì gốc tin cậy thì dừng, ghi thành định hướng. Trước E3 **không** được tuyên bố tương thích.

## C2. Bằng chứng không tri thức

### Cần tách hai mục tiêu hay bị gộp
1. **Giấu giá trị:** "GPA ≥ 3,2" mà không lộ GPA. Hiện làm bằng mục ký sẵn, chỉ cho mốc định trước.
2. **Không bị theo dấu:** hai bên xác minh không biết họ gặp cùng một người. Hiện **chưa có**.

**Vì sao đổi sang chữ ký BBS chưa đạt mục tiêu 2.** Mỗi lần trình bày hiện để lộ ít nhất tám dấu nhận dạng cố định: DID người học, mã văn bằng, chữ ký đơn vị cấp, danh sách
băm, muối, chỉ số trạng thái, gốc Merkle và đường dẫn. BBS che được chữ ký, còn bảy thứ kia vẫn nối được. Chuỗi công khai càng làm việc nối dễ hơn.

### Bước 1: chứng minh khoảng cho GPA (nên làm, cỡ M)
Dùng cam kết Pedersen và bằng chứng khoảng, giữ nguyên toàn bộ kiến trúc.

- **Lúc cấp:** đặt `g` = GPA × 100 (0–400), `r` ngẫu nhiên. Đơn vị cấp thêm thuộc tính `vnu:gpaCommit` = `C = g·G + r·H` trên nhóm ristretto255. `H` sinh bằng băm vào nhóm từ
  nhãn công khai để không ai biết quan hệ giữa `G` và `H`. `C` nằm trong phần đơn vị cấp đã ký.
- **Giữ `(g, r)`** ở phong bì mã hoá của người học, **tách khỏi** `vnu:disclosures`: lỡ chia sẻ `r` là lộ điểm.
- **Lúc trình bày** ngưỡng `t` bất kỳ: chứng minh `d = g − t` nằm trong `[0, 512)`. Tách `d` thành 9 bit, cam kết từng bit, mỗi bit một chứng minh "là 0 hoặc 1" (Schnorr dạng OR), và tổng có
  trọng số khớp `C − t·G`. Nếu `g < t` thì `d` âm, không tách được thành 9 bit, nên không lập được bằng chứng.
- **Chống chép lại:** thử thách Fiat–Shamir phải băm đủ `G, H, C, t`, mọi cam kết bit, băm văn bằng, mã một lần và bên nhận. Thiếu thứ nào là có đường giả mạo hoặc dùng lại.
- **Cỡ ước tính:** mỗi bit khoảng 32 byte cam kết + 96 byte chứng minh, tổng khoảng 1,2 KB. Tốc độ trên điện thoại **[cần đo]**.
- **Thư viện:** `@noble/curves` đang dùng có ristretto255 và băm vào nhóm; không cần gói mới. Phần kiểm chỉ chạy ở trình duyệt bên hỏi. Go chỉ cần coi thuộc tính mới như thuộc tính thường.

**Tuyên bố đúng mức:** không tri thức **về điểm số**. Người học vẫn bị nhận ra qua DID. Đơn vị cấp vẫn biết điểm. Hỏi nhiều ngưỡng vẫn khoanh được điểm, nên ví phải nhớ và cảnh báo khi cùng
một bên hỏi nhiều lần. Văn bằng cũ không dùng được. Đây là mật mã tự ghép từ thành phần chuẩn, **chưa được bên ngoài rà soát**: gắn nhãn "thử nghiệm" trên production.

**Xong khi:** đúng ở biên `g = t`; `g = t − 1` không lập được bằng chứng; đổi một byte ở từng thành phần, đổi `t`, đổi mã một lần, đổi bên nhận đều hỏng; điểm không hợp lệ và số vượt bậc
nhóm bị từ chối; đột biến bỏ từng thành phần khỏi thử thách đều bị bắt; vector đối chiếu một bản cài độc lập (viết riêng bằng ngôn ngữ khác trong ca kiểm).

### Bước 2: BBS tách riêng (bản thử nghiệm, cỡ L–XL)
W3C có `bbs-2023` ở mức Candidate Recommendation; lần tra này không thấy bản cuối. Cần khoá BLS12-381 riêng, công bố trong tài liệu DID.

Phần khó là giữ được kiểm tra hiệu lực mà không lộ chỉ số. Hướng gọn nhất là **vé hiệu lực ngắn hạn**:
1. Văn bằng gốc giữ nguyên như hiện nay, có neo chuỗi.
2. Người học trình văn bằng gốc cho **chính đơn vị cấp**. Đơn vị cấp kiểm chuỗi, cấp một vé BBS chứa vài thuộc tính, hạn làm tròn theo tuần (hạn lẻ từng người cũng là dấu nhận dạng).
3. Bên xác minh chỉ nhận bằng chứng dẫn xuất từ vé: khoá đơn vị cấp, còn hạn, thuộc tính được mở, gắn mã một lần.

**Đánh đổi:** thu hồi chỉ có tác dụng khi vé hết hạn; đơn vị cấp phải trực tuyến định kỳ; bằng chứng không gắn chuỗi trực tiếp nên bộ xác minh ba nhóm phải có kết luận riêng. Tập người cùng
đơn vị cấp và cùng thuộc tính quá nhỏ thì vẫn đoán ra người. Phải khoá vé vào bí mật của người học, không thì cho mượn vé được.

### Bước 3: chứng minh cả văn bằng trong mạch (nghiên cứu, cỡ XL)
Mạch chứng minh "tôi có lá trong một gốc đã neo, đơn vị cấp hợp lệ, chưa thu hồi, GPA ≥ t" mà không lộ gốc hay chỉ số.

- **SHA3 đắt trong mạch.** Lô 1.024 cần khoảng 11 lần băm chỉ cho cây, chưa kể băm nội dung và kiểm Ed25519. Ước tính sơ bộ trên một triệu ràng buộc, có thể quá nặng cho trình duyệt **[cần đo]**.
  Giảm bằng cây thứ hai dùng hàm băm hợp mạch (Poseidon), đổi lại là thêm một gốc và một giả định mật mã.
- **Giấu gốc** cần tập các gốc cũng có cấu trúc chứng minh thành viên; hiện chuỗi lưu bảng rời, nên phải có thêm module hoặc bên tổng hợp.
- **Kiểm trên chuỗi:** Aptos có phép toán BN254 và BLS12-381 đủ cho Groth16, nhưng hệ thống **không cần** kiểm trên chuỗi vì bên xác minh kiểm trong trình duyệt.
- **Hướng đáng theo dõi:** Longfellow ZK, chứng minh trên chữ ký ECDSA P-256 sẵn có, đã dùng trong Google Wallet. Không hợp Ed25519 + SHA3 hiện tại nhưng hợp văn bằng P-256 của C1. Tức **làm C1 E0
  trước sẽ mở đường cho hướng này**.

**Đề xuất:** làm bước 1 thật. Bước 2 là bản thử nghiệm riêng nếu cần chiều sâu nghiên cứu. Bước 3 chỉ nên là một phép đo và bàn luận.

## C3. Chữ ký chống máy tính lượng tử

**Vấn đề.** Máy lượng tử đủ mạnh sẽ giả được chữ ký Ed25519. Văn bằng cần kiểm được sau hàng chục năm.

**Đang có sẵn một phần bảo vệ.** SHA3-256 không bị phá theo cách đó. Gốc Merkle neo **trước** khi có máy lượng tử chứng minh nội dung đã tồn tại lúc ấy, miễn lịch sử chuỗi còn đáng tin. Vậy văn bằng cũ
không mất hết giá trị; nguy cơ chính là lô **mới** bị giả sau này.

**Cách làm rẻ:** không ký ML-DSA cho từng văn bằng (chữ ký ML-DSA-44 dài 2.420 byte, lô 1.024 tốn khoảng 2,5 MB). Ký **một lần trên gốc Merkle của lô** cùng đơn vị cấp, loại, dải chỉ số, thời điểm.
Khoá công khai ML-DSA công bố trong tài liệu DID. Chữ ký lô kèm vào phong bì; bộ xác minh thêm phép **tham khảo** "Có chữ ký hậu lượng tử", chưa đổi kết luận.

**Tình trạng chuẩn:** ML-DSA là chuẩn của NIST. Bộ chữ ký cho Data Integrity (`mldsa44-jcs-2024`) mới là báo cáo của nhóm cộng đồng W3C (04/2026), tự ghi là thử nghiệm và không dùng cho production.
⇒ Không tuyên bố theo chuẩn W3C; dùng nhãn riêng.

**Giới hạn:** tài khoản Aptos và hội đồng vẫn ký Ed25519, nên hệ thống **không** "chống lượng tử toàn phần". Cần thêm thư viện ML-DSA vào giao diện: xem kích thước và tình trạng rà soát trước.

---

## 2. Quan hệ giữa các mục

- B1 và C2 bước 1 cùng giải bài toán GPA. Chỉ làm một thì chọn **C2 bước 1** nếu muốn điểm nhấn kỹ thuật, **B1** nếu muốn nhanh và chắc. Làm cả hai thì B1 là đường lùi cho ví cũ.
- C1 cần các mục boolean của B1 để hỏi ngưỡng qua ví ngoài.
- C1 E0 (khoá P-256) mở đường cho chứng minh kiểu Longfellow ở C2 bước 3.
- A1 nên có trước A3: phát hiện rẻ hơn ngăn chặn.
- B1, C2 bước 1 và C3 đều đụng định dạng văn bằng. Nếu làm nhiều mục, **gom vào một lần đổi định dạng** để bộ xác minh chỉ phải hỗ trợ thêm một phiên bản.

## 3. Việc phải hỏi trước khi làm

| Mục | Cần người dùng quyết |
|---|---|
| A1, A3 | Áp migration lên Neon; A3 mức chặt còn cần nâng cấp gói qua hội đồng |
| A2 | Chọn nhà cung cấp nút thứ hai |
| B1, C2 | Mốc GPA, thang điểm |
| B5 | Trần chi mỗi ngày của ví trả phí |
| C1 | Ví ngoài để thử; có xin chứng thư X.509 không |
| C2, C3 | Chấp nhận nhãn "thử nghiệm" trên production, hay chỉ để ở `dev` |

## 4. Nguồn

- OpenID4VP 1.0: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
- OpenID4VCI, OpenID4VP bản cuối: https://startwithidentity.com/answers/are-openid4vci-and-openid4vp-final/
- HAIP 1.0: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html
- Bộ kiểm hợp chuẩn: https://openid.net/?p=71965
- SD-JWT VC: https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/
- BBS Data Integrity: https://www.w3.org/TR/2024/CRD-vc-di-bbs-20241015
- Longfellow ZK: https://datatracker.ietf.org/meeting/124/materials/slides-124-dispatch-longfellow-zero-knowledge-credentials-00 · https://www.abetterinternet.org/post/research-zero-knowledge-proofs/
- Chữ ký hậu lượng tử: https://www.w3.org/community/reports/credentials/CG-FINAL-di-quantum-safe-20260422/
- Aptos trả phí hộ: https://aptos.dev/build/guides/sponsored-transactions
- Mật mã trên Aptos: https://aptos.dev/build/smart-contracts/cryptography

Các trang trên được đọc qua kết quả tìm kiếm, chưa đọc trọn văn bản chuẩn. Trước khi viết mã cho C1, C2 bước 2 hoặc C3 phải đọc bản gốc.
