# Vận hành đa chữ ký cho quyền gốc và quyền nâng cấp gói

> **Ghi chú v3 (23/12/2026):** ở gói v3 root là tài khoản `0x1::multisig_account` ngay từ khi dựng (publish bằng ví triển khai → `propose_root(multisig)`
> → `accept_root` thực thi qua multisig); dịch vụ và giao diện (trang `/council`) làm việc của root bằng giao dịch thực thi multisig.
> Thiết kế: `THIET-KE-V3.md` mục 2; địa chỉ gói và multisig v3 **sẽ cập nhật sau khi publish (P4/P5)**. Văn bản dưới đây là kế hoạch cho gói
> production hiện hành.

Tài liệu kế hoạch, chưa thực hiện. Mọi bước ghi chuỗi là giao dịch thật, không lùi được
(trừ chỗ nêu rõ), nên mỗi bước cần người dùng duyệt. Kèm `scripts/multisig-root-plan.mjs`
(chỉ đọc chuỗi, in kế hoạch; không ký, không gửi).

## 1. Hai đặc quyền độc lập

| | Quyền gốc (authority root) | Quyền nâng cấp/khoá gói |
|---|---|---|
| Lưu ở | `Authority.root_admin` trong module `authority` | `ObjectCore.owner` của object gói `0x9ef9...` |
| Hiện tại | deployer `0x0ede...` | deployer `0x0ede...` |
| Chuyển | `propose_root` rồi `accept_root` (`contracts-v2/sources/authority.move:190-221`) | chuyển chủ object (không dùng ở đây) |
| Khoá | không có | `0x1::object_code_deployment::freeze_code_object`, policy 1 sang 2, KHÔNG đảo ngược |

Chuyển root không chuyển quyền nâng cấp, và ngược lại. Cần xử lý riêng từng quyền.

`accept_root` chỉ yêu cầu signer là `pending_root` và địa chỉ đó không giữ vai trò sống
(`holds_live_role`). Địa chỉ multisig vì vậy nhận được root nếu nó chưa là admin/issuer.

## 2. Mô hình multisig

`0x1::multisig_account` (`create_with_owners`, `create_transaction`, `approve_transaction`,
thực thi payload Multisig). Đề xuất 3/5: chịu được mất 2 khoá, cần 3 khoá mới ký được.
Chủ sở hữu nên ở các thiết bị/người khác nhau.

## 3. Các bước

1. Tạo multisig (ngưỡng 3, 5 chủ sở hữu). Ghi lại địa chỉ.
2. Deployer gọi `propose_root(multisig)`. Quyền chưa đổi.
3. Multisig đề xuất `accept_root`, đủ 3 phê duyệt, thực thi.
4. Kiểm: `get_root_admin` = multisig, `get_pending_root` = `0x0` (chạy lại `multisig-root-plan.mjs`).
5. Deployer gọi `freeze_code_object` (sau danh sách kiểm ở mục 4).
6. Lưu lạnh hoặc huỷ khoá deployer: chỉ khi người dùng quyết.

Lệnh CLI đầy đủ do script in ra, đã điền địa chỉ gói và root/chủ gói đọc từ chuỗi.

## 4. Danh sách kiểm trước khi khoá gói

- Mọi nâng cấp dự định đã xong (sau khoá không sửa được hợp đồng, kể cả lỗi).
- Bản đang chạy khớp mã nguồn, `abi-check` khớp, `scripts/test.sh` TẤT CẢ ĐẠT.
- Mọi entry khởi tạo resource mới đã chạy (resource mới sau này không thêm được).
- Đã chuyển và kiểm xong root (bước 4), vì sau khoá vẫn đổi được root nhưng không vá được lỗi.
- Mô phỏng `freeze_code_object` thành công (mục 5).
- Sao lưu địa chỉ, danh sách chủ sở hữu, ngưỡng ở nơi an toàn.

## 5. Mô phỏng an toàn

`POST /v1/transactions/simulate` với chữ ký toàn 0 và khoá công khai thật của deployer
(bài học 17), cho `propose_root` và `freeze_code_object`. Không cần khoá riêng.
Payload kiểu Multisig chưa kiểm được định dạng trên Movement (tự tin khoảng 50%): diễn tập
trên một gói THỬ RIÊNG (không phải gói local đang dùng: chuyển root local làm hỏng luồng quản trị).

## 6. Hệ quả vận hành

- Giao diện `/root` và đăng nhập JWT root không dùng được với địa chỉ multisig (không có khoá để ký nonce).
  Thao tác root làm qua CLI, rồi đồng bộ chỉ mục CSDL.
- Backend kiểm người gửi (`backend-go/internal/chain/client.go:329-336`): giao dịch thực thi
  Multisig có sender là chủ sở hữu thực thi; cần xác nhận cách đối chiếu trước khi dựa vào.
- `scripts/deploy.sh verify` (dòng 325-326) đòi `upgrade_policy == 1`. Sau khi khoá (policy 2) cần
  cờ chấp nhận 2; chưa sửa ở đây vì tệp đang có người sửa.

## 7. Rủi ro (xếp từ cao xuống)

1. Khoá gói không đảo ngược: lỗi hợp đồng phát hiện sau đó không vá được.
2. Mất ngưỡng khoá (mất quá 2/5): multisig không ký được nữa, root bị kẹt vĩnh viễn.
3. Giao diện không điều khiển root: thao tác quản trị thủ công qua CLI, dễ sai.
4. Thứ tự ký: khoá gói trước khi chuyển/kiểm root, hoặc `accept_root` khi địa chỉ đã giữ vai trò sống (`role_conflict`).

## 8. Đảo ngược

- Trước bước 3: root gọi `cancel_root_transfer`.
- Sau bước 3: chỉ bằng multisig tự `propose_root` cho địa chỉ khác rồi bên đó `accept_root`.
- `freeze_code_object`: không đảo ngược.
