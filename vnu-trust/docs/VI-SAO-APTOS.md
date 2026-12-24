# Vì sao VNU-Trust chạy trên Aptos thay cho Movement

> Tài liệu duy nhất giải thích việc đổi mạng; các tài liệu khác chỉ mô tả hệ thống đang chạy trên Aptos testnet.
> Trạng thái mạng đọc trực tiếp từ nút đầy đủ ngày 25/12/2026.

## Tóm tắt

Hệ thống ban đầu chạy trên Movement testnet. Từ ngày 10/12/2026 mạng này chỉ cho một địa chỉ của nhà vận hành đăng hợp đồng, nên phiên
bản hợp đồng mới (hội đồng 3/5, lô tối đa 1024 văn bằng) không đăng lên được. Aptos dùng cùng ngôn ngữ Move và cùng giao diện
nút đầy đủ, không có rào này, nên hệ thống chuyển sang Aptos testnet ngày 24/12/2026.

## Lý do trực tiếp: Movement khoá việc đăng hợp đồng

| Mạng | Tài nguyên `0x1::code::PublishAllowlist` (25/12/2026) | Ai đăng được hợp đồng |
|---|---|---|
| Movement testnet (chain id 250) | bật, danh sách có đúng một địa chỉ `0xa550c18` | chỉ địa chỉ đó |
| Movement mainnet (chain id 126) | bật, danh sách có 10 địa chỉ | chỉ các địa chỉ trong danh sách |
| Aptos testnet (chain id 2) | không có tài nguyên này | mọi tài khoản có đủ phí |

- Rào ở testnet do giao dịch phiên bản sổ cái 272993469 đặt, ngày 10/12/2026 lúc 14:02 giờ Việt Nam, người gửi `0xa550c18`.
- Mô phỏng đăng gói thử từ ví của dự án bị từ chối với lỗi `EPUBLISHING_NOT_ALLOWED`. Rào xét địa chỉ người gửi, nên nạp thêm token hay
  tạo ví mới đều không qua được. Đăng qua đối tượng (`object_code_deployment`) cũng bị chặn.
- Chúng tôi không tìm thấy thông báo nào của Movement về rào này trong tài liệu và kho mã đã đọc, nên không biết lý do hay thời hạn.

Tự kiểm lại:

```bash
curl -s https://testnet.movementnetwork.xyz/v1/accounts/0x1/resource/0x1::code::PublishAllowlist
curl -s https://api.testnet.aptoslabs.com/v1/accounts/0x1/resource/0x1::code::PublishAllowlist
```

## Tình hình hiện tại của Movement

- Mạng vẫn chạy: cả testnet và mainnet vẫn tạo khối ngày 25/12/2026. Gói cũ của dự án đã đăng từ trước rào.
- Trước 10/12/2026, ví thường có đủ phí đăng được hợp đồng trên testnet; dự án đã đăng nhiều gói theo cách đó. Nay testnet chỉ nhận từ một địa chỉ.
- Nâng cấp gói cũ cũng đi qua cùng hàm `0x1::code::publish_package` nên cũng bị chặn. Ngoài ra bản v3 đổi bố cục dữ liệu, không nâng cấp
  từ gói cũ được mà phải đăng gói mới.

## Vì sao chọn Aptos

| Tiêu chí | Aptos testnet |
|---|---|
| Ngôn ngữ hợp đồng | Cùng Move và cùng khung chuẩn, nên giữ được thiết kế và bộ kiểm thử hợp đồng |
| Ví và chữ ký | Cùng Ed25519, cùng cách suy ra địa chỉ: ví cũ dùng lại được |
| Giao tiếp với nút | Cùng dạng REST, có `/transactions/encode_submission`, nên trình duyệt vẫn tự ký mà không cần Aptos SDK |
| Đăng hợp đồng | Mở cho mọi tài khoản |
| Quyền gốc | Có sẵn `0x1::multisig_account` cho hội đồng 3/5 |

## Đánh đổi

- **Dữ liệu cũ không chuyển sang.** Văn bằng, DID và vai trò trên gói Movement `0x9ef94ab3…` không có trên gói Aptos; hệ thống lập lại từ đầu.
- **Không có vòi token gọi bằng máy.** Aptos testnet chỉ phát token qua trang web có đăng nhập, nên dịch vụ có vòi riêng cấp phí giao dịch
  cho ví mới (`POST /api/gas/drip`, có hạn mức).
- **Vẫn là mạng thử nghiệm.** Aptos testnet cũng có thể bị đặt lại hoặc đổi chính sách. Triển khai chính thức cần mainnet hoặc mạng riêng
  của liên minh các trường; hợp đồng Move giữ nguyên được trong cả hai trường hợp.
