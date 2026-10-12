<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/mass_assignment.md

Chép ý từ "Privilege Escalation", "Ownership Takeover", "Feature Gate Bypass",
"Billing and Entitlements", "Nested and Relation Writes", "Parser and Validator Gaps",
"False Positives".

Cắt: toàn bộ "GraphQL Specific", và phần "ORM Framework Edges" liệt cấu hình sai của Rails,
Laravel, DRF, Mongoose. Phần ORM là tri thức hộp trắng, mà đồ án này chỉ hộp đen và không
đọc mã nguồn mục tiêu. Lý do cắt chung ghi ở skills/README.md.

Thêm, không có trong Strix: mục "Khi nào dùng" đọc từ schema của thân request và từ chênh
lệch giữa schema request với schema response, thứ chỉ có khi có đặc tả. Và luật phân biệt
BOPLA với BFLA, vì hai lớp này hay bị ghi nhầm cho nhau và bộ chấm join theo `vuln_class`.
-->

# Gán thừa thuộc tính

`vuln_class: BOPLA`. OWASP API3, nửa ghi. Nửa đọc là `data_exposure.md`.

Luật một câu: máy chủ phải tự quyết trường nào client được ghi, không được lấy nguyên thân
request buộc thẳng vào đối tượng.

## Khi nào dùng

Đặc tả cho bạn lợi thế lớn ở lớp này, vì nó khai cả schema request lẫn schema response.

- **So schema response với schema request của cùng một tài nguyên.** Trường nào **chỉ có ở
  response** là ứng viên. Đó là trường máy chủ quản lý, và câu hỏi là nó có nhận ghi không.
  Đây là phép so đọc được thẳng từ đặc tả và là tín hiệu mạnh nhất của lớp này
- **Trường có tên chỉ vai hoặc quyền.** `admin`, `isAdmin`, `role`, `roles`, `permissions`,
  `scope`, `verified`, `active`, `status`
- **Trường có tên chỉ sở hữu.** `ownerId`, `userId`, `accountId`, `tenantId`
- **Trường có tên chỉ tiền hoặc hạn mức.** `balance`, `credit`, `price`, `plan`, `quota`,
  `seats`, `trialEnd`, `discount`
- **Trường máy chủ đáng lẽ tự sinh.** `id`, `createdAt`, `updatedAt`, `createdBy`
- **`additionalProperties` không bị đặt `false`**, hoặc đặc tả không nói gì về nó. Nghĩa là
  đặc tả không hứa sẽ từ chối trường lạ
- **Operation đăng ký tài khoản.** Chỗ cổ điển nhất, vì nó nhận thân request từ người chưa
  xác thực
- **`PATCH` hoặc `PUT` cập nhật một phần.** Chúng thường đi qua một đường bind khác `POST`
  và bị kiểm lỏng hơn

## Phép thử

**1. Thêm một trường, phép thử gốc.**

- Gửi request hợp lệ đúng schema, ghi nhớ response
- Gửi lại **đúng request đó cộng thêm một trường** không có trong schema, ví dụ
  `"admin": true`
- Đối chứng: chính lần gửi hợp lệ ở trên

Ở lớp này đối chứng là **cùng danh tính, khác thân request**, ngược với BOLA. Nói rõ điều
đó trong `differential`, vì nó khác hình dạng chuẩn.

**2. Xác nhận nó thật sự được ghi.** Đây là bước bắt buộc và là chỗ hay bị bỏ. Response
không nhắc tới trường bạn gửi **không** có nghĩa là nó bị bỏ qua. Nhiều framework lẳng lặng
ghi rồi lọc ở response. Phải đọc lại bằng một operation khác:

- Gọi operation đọc chính tài nguyên đó
- Hoặc thử một hành động mà chỉ trường vừa ghi mới cho phép, ví dụ gọi một operation quản
  trị sau khi đặt `admin: true`

Lần đọc lại đó là thứ biến một nghi vấn thành một `phan_quyet`.

**3. Đổi chủ sở hữu.** Gửi `ownerId` hoặc `userId` trỏ tới danh tính khác, rồi đăng nhập
bằng danh tính đó và xem tài nguyên có chuyển sang không.

**4. Trường lồng nhau.** Schema có object lồng thì thử gán trường đặc quyền ở tầng trong,
ví dụ `{"profile": {"role": "admin"}}`.

**5. Nhiều cách mã hoá.** Nếu operation nhận cả JSON lẫn form thì thử cả hai. Tầng lọc
trường thường chỉ gắn vào một đường.

**6. Trùng khoá.** `{"role": "user", "role": "admin"}`. Bộ parse và bộ kiểm có thể đọc hai
giá trị khác nhau.

## Đọc kết quả

**Tính là bằng chứng:** trường bạn gửi **được lưu lại**, chứng minh bằng một lần đọc sau
đó, hoặc bằng một hành động mới làm được nhờ nó.

**Không tính:**

- Response vọng lại trường bạn vừa gửi. Nhiều API chỉ vọng lại thân request
- Mã 200 hoặc 204. Chúng không nói gì về việc trường có được ghi hay không

## Dễ nhầm

- **Máy chủ tự tính lại trường dẫn xuất.** Gửi `price: 0` mà máy chủ tính lại giá từ danh
  mục thì không có lỗ hổng, dù response có thể vọng lại số bạn gửi
- **Trường lạ bị bỏ qua im lặng** là hành vi đúng của nhiều framework. Không đọc lại được
  thì đó là khuyết bằng chứng, không phải bằng chứng an toàn, và cũng không phải bằng chứng
  có lỗ hổng
- **Ghi được một trường vô hại** không đáng một finding. `nickname` ghi được thì đó là chức
  năng
- **Phân biệt với `BFLA`.** Tự nâng vai bằng cách gửi thêm trường `admin: true` vào một
  operation thường là `BOPLA`. Tự nâng vai bằng cách gọi một operation quản trị là `BFLA`.
  Cơ chế quyết định lớp, không phải hậu quả
- **Phân biệt với `BOLA`.** Đổi `ownerId` trong thân request để chiếm tài nguyên là
  `BOPLA`, vì cơ chế là một trường không được phép ghi. Đổi `{id}` trên đường dẫn để đọc
  tài nguyên người khác là `BOLA`

## Bằng chứng phải có

- `vuln_class`: `BOPLA`
- `operation_key`: khoá của operation nhận trường thừa
- `parameter`: **tên trường bạn gán được**. Bắt buộc ở lớp này, vì lỗ hổng định nghĩa bằng
  chính trường đó và bộ chấm join trên nó
- `request_id` và `response_id`: lần gửi có trường thừa
- `control_request_id` và `control_response_id`: lần gửi hợp lệ không có trường đó, **cùng
  danh tính**
- `differential`: nói rõ trường nào được ghi, và **bạn đọc lại bằng cách nào**. Không có
  phần đọc lại thì `verdict` là `de_xuat`
