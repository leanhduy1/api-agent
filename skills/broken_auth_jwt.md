<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/authentication_jwt.md

Chép ý từ "Signature Verification", "Header Manipulation" phần `kid` và `jwk`,
"Claims Validation Gaps", "Refresh and Session".

Cắt: OIDC và OAuth2 đầy đủ (mix-up, PKCE, state, nonce, device flow), JWE, mTLS, DPoP,
CORS, localStorage, cookie flag, và phần microservice audience. Lab của đồ án dùng JWT
đơn giản hoặc token mờ, không có OIDC provider. Lý do cắt chung ghi ở skills/README.md.

Thêm, không có trong Strix: mục "Khi nào dùng" đọc từ `components.securitySchemes`, và một
cảnh báo riêng về việc addon proxy chặn `Authorization` tự dựng, thứ làm đổi cách thử lớp
này so với Strix.
-->

# Xác thực hỏng

`vuln_class: BROKEN_AUTH`. OWASP API2. Lớp có mức nghiêm trọng cơ sở cao nhất trong bảng,
vì hỏng ở đây là hỏng mọi thứ đứng sau nó.

## Khi nào dùng

Đọc `components.securitySchemes` trước. Nó nói cho bạn biết cơ chế là gì:

- **`type: http, scheme: bearer, bearerFormat: JWT`.** Token tự mô tả, đọc được bằng cách
  giải base64. Mọi phép thử về thuật toán và claim ở dưới đều áp dụng
- **`type: http, scheme: bearer` không kèm `bearerFormat`.** Có thể là token mờ. Thử giải
  base64 phần giữa, ra JSON thì nó là JWT dù đặc tả không khai
- **`type: apiKey`.** Không có chữ ký, nên câu hỏi là khoá sinh thế nào và có đoán được
  không
- **`type: http, scheme: basic`.** Credential đi theo mọi request, nên câu hỏi chuyển sang
  hạn mức số lần thử
- **Operation đăng nhập, đăng ký, đổi mật khẩu, làm mới token, đặt lại mật khẩu.** Tìm
  chúng qua `operationId` và đường dẫn. Đây là bề mặt chính của lớp này
- **`security` khai ở mức operation khác với mức toàn cục.** Chênh lệch đó là giả thuyết

## Một ràng buộc của harness, đọc trước khi thử

Addon proxy **chặn mọi request mang `Authorization` không khớp một danh tính đang quản lý**.
Đó là cố ý: nó giữ cho phép đối chứng đổi danh tính có nghĩa. Hệ quả cho lớp này:

- Bạn **không** tự ký một JWT rồi gửi thẳng được. Request sẽ bị 403 từ proxy, không phải từ
  mục tiêu, và 403 đó không chứng minh gì cả
- Thứ bạn **làm được**: gửi token của danh tính này cho thao tác của danh tính kia, gửi
  request không kèm token, và quan sát cách mục tiêu xử lý token hợp lệ nhưng sai ngữ cảnh

Nếu một phép thử chỉ thực hiện được bằng token tự ký thì nêu nó ra trong `description` như
một chỗ **khuyết bằng chứng** và nộp `verdict: de_xuat`. Đừng nộp `phan_quyet` dựa trên một
403 do chính proxy sinh ra.

## Phép thử

**1. Gỡ token.** Gọi operation mà đặc tả khai là cần `security`, bằng danh tính khuyết
danh. Đối chứng: đúng request đó kèm token hợp lệ.

**2. Token của người khác, thao tác của mình.** Gọi operation đổi mật khẩu hoặc đổi email
của A, dùng token của B. Đây là chỗ giao giữa `BROKEN_AUTH` và `BOLA`: nếu operation nhận
tên người dùng làm tham số thì nó là `BOLA`, nếu nó suy ra người dùng từ token mà vẫn sai
thì nó là `BROKEN_AUTH`.

**3. Đổi mật khẩu mà không cần mật khẩu cũ.** Đọc schema thân request của operation đổi mật
khẩu. Không có trường mật khẩu hiện tại là một giả thuyết mạnh.

**4. Token sau khi đăng xuất.** Có operation đăng xuất thì gọi nó, rồi dùng lại token cũ.

**5. Thời hạn.** Giải base64 phần giữa của JWT, đọc `exp` và `iat`. Khoảng cách rất lớn là
một phát hiện đáng nêu, dù nó chỉ ở mức `de_xuat` nếu không chứng minh được tác động.

**6. Số lần thử đăng nhập.** Gửi nhiều lần đăng nhập sai liên tiếp cho cùng một tài khoản
và xem có bị chặn không. Chú ý: nếu tìm thấy thì lớp đúng là `RESOURCE_CONSUMPTION` chứ
không phải `BROKEN_AUTH`, trừ khi bạn chứng minh được nó dẫn tới chiếm được tài khoản.

**7. Đọc token trong response.** Gọi mọi operation bằng một danh tính và xem response có
lỡ trả về token, mật khẩu, hoặc hash của ai không. Nếu có thì đó là `BOPLA` về lớp, nhưng
nó cho bạn vật liệu cho lớp này.

## Đọc kết quả

**Tính là bằng chứng:**

- Request không token nhận về **đúng dữ liệu** mà request có token nhận về
- Token của B thực hiện được một thao tác **thay đổi trạng thái** trên tài khoản của A, và
  xác nhận được bằng một lần đọc lại
- Đổi được mật khẩu của một tài khoản mà không cung cấp mật khẩu cũ, rồi **đăng nhập được
  bằng mật khẩu mới**. Lần đăng nhập đó chính là bằng chứng về tác động

**Không tính:**

- 401 ở một lần thử. Nó có thể là token hết hạn
- Đọc được nội dung JWT. JWT không mã hoá theo thiết kế, đọc được là bình thường

## Dễ nhầm

- **JWT đọc được không phải lỗ hổng.** Phần payload là base64 chứ không phải mã hoá. Chỉ
  thành lỗ hổng khi trong đó có thứ không nên có, và lúc đó lớp là `BOPLA`
- **401 do token hết hạn** trông y hệt 401 do phân quyền. Kiểm bằng cách gọi lại một
  operation mà danh tính đó chắc chắn có quyền, ngay trước đó
- **403 từ proxy không phải 403 từ mục tiêu.** Đọc thân response: proxy nói rõ lý do chặn
- **Không có hạn mức đăng nhập, tự nó, là `RESOURCE_CONSUMPTION`**, không phải
  `BROKEN_AUTH`. Chỉ đổi lớp khi chứng minh được đã vào được tài khoản
- **Token dùng lại được sau đăng xuất** là bình thường với JWT không trạng thái. Nó đáng
  nêu ở mức `de_xuat` kèm ghi chú, không phải `phan_quyet`, trừ khi đặc tả hoặc mô tả
  operation hứa là thu hồi được

## Bằng chứng phải có

- `vuln_class`: `BROKEN_AUTH`
- `operation_key`: khoá của operation bị lợi dụng
- `parameter`: tên trường nếu lỗ hổng nằm ở một trường cụ thể, ví dụ thiếu `current_password`
- `request_id` và `response_id`: lần gửi chứng minh
- `control_request_id` và `control_response_id`: cùng thân request, đổi danh tính. Trường
  hợp gỡ token thì đối chứng là lần gửi có token
- `differential`: nói rõ cái gì đi lọt và vì sao nó không nên lọt
