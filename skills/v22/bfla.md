<!--
BIẾN THỂ CỦA `skills/bfla.md` CHO NHÁNH `full_v22`, 02/12/2026, mục 416 `DECISIONS.md`,
`docs/RAO_CAN_TOOL.md` mục 2.5. Bản gốc nói ba điều ngược nhau về operation không đòi xác thực: mục
"Khi nào dùng" coi nó là tín hiệu, còn "Không tính" và "Dễ nhầm" coi nó là đúng thiết kế, và hai mục
sau thắng ở 5 trên 5 lần chạy crAPI. Bản gốc cũng không phân biệt `security: []` tường minh với vắng
khoá `security`, trong khi tool `spec_operation` đã in phân biệt đó (`auth_khai`).

Bản này sửa đúng ba chỗ cho thống nhất: khai báo "không cần xác thực" là lời khai của người viết đặc
tả, nó mô tả hành vi chứ không biện minh cho hành vi. Câu hỏi quyết định là **việc** operation làm có
phải việc công khai hay không. Theo OWASP API Security Top 10 2023, API5 hỏi đúng câu "người dùng
thường hay khuyết danh có gọi được chức năng không dành cho họ không", không hỏi đặc tả khai gì.
-->
<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/broken_function_level_authorization.md

Chép ý từ "High-Value Actions", "Surface Enumeration", "Signals", "Verb Drift and Aliases",
"Feature Flag Bypass", "Batch Job Paths".

Cắt: GraphQL mutation, gRPC reflection, mobile app bundle, edge và core mismatch qua SSRF,
header do gateway chèn. Ba thứ đầu ngoài phạm vi REST, hai thứ sau giả định một kiến trúc
nhiều tầng mà lab của đồ án không có. Lý do cắt chung ghi ở skills/README.md.

Thêm, không có trong Strix: mục "Khi nào dùng" đi từ `security` và đường dẫn trong đặc tả,
và mục "Bằng chứng phải có" nối vào mô hình finding.
-->

# BFLA, phân quyền mức chức năng

`vuln_class: BFLA`. OWASP API5. Khác BOLA ở chỗ BOLA hỏi "đối tượng này có phải của bạn
không", BFLA hỏi "**hành động này** có phải của vai bạn không".

Luật một câu: chỗ thực hiện hành động phải tự kiểm vai, không được tin vào việc giao diện
đã giấu nút bấm đi.

## Khi nào dùng

- **Đường dẫn có tiền tố chỉ vai.** `/admin/`, `/internal/`, `/staff/`, `/manage/`,
  `/_debug`. Tín hiệu mạnh nhất và đọc được ngay từ `paths`
- **`operationId` hoặc `summary` mang động từ đặc quyền.** `delete`, `approve`, `refund`,
  `suspend`, `impersonate`, `promote`, `reset`, `override`, `grant`
- **Hai operation có schema gần giống nhau nhưng khác `security`.** Chính chênh lệch đó là
  giả thuyết: nếu một cái đòi vai cao mà cái kia không, có thể cái kia làm được việc tương
  đương
- **Operation không đòi xác thực** trong một đặc tả mà phần lớn operation đều đòi. Tool
  `spec_operations` ghi hai trường hợp ở cột xác thực, `spec_operation` ghi ở trường `auth_khai`:
  **"tường minh không cần"** nghĩa là đặc tả ghi `security: []` để ghi đè yêu cầu chung, **"không
  khai"** nghĩa là operation kế thừa `security` toàn cục nếu có. Cả hai đều là tín hiệu khi operation **ghi** dữ liệu, tạo
  bản ghi gắn với người khác, hay trả dữ liệu của người khác. Lời khai không cần xác thực chỉ cho
  biết người viết đặc tả **định** gì, nó không chứng minh việc đó an toàn
- **Hai phiên bản cùng tồn tại.** `/v1/` và `/v2/` cùng làm một việc. Bản cũ thường bị kiểm
  lỏng hơn
- **Operation thao tác lên tài nguyên của người khác theo thiết kế**, ví dụ danh sách toàn
  bộ người dùng. Nó tồn tại là hợp lệ, câu hỏi là ai gọi được

## Phép thử

Cần **hai danh tính khác vai**. Gọi chúng là vai thấp và vai cao.

**1. Gọi thẳng bằng vai thấp, phép thử gốc.**

- Đăng nhập vai cao, gọi operation đặc quyền, ghi nhớ hình dạng response thành công
- Đăng nhập vai thấp, gọi **đúng operation đó với đúng thân request đó**
- Đối chứng: chính lần gọi bằng vai cao ở trên

**2. Gọi khi chưa đăng nhập.** Dùng `as_identity` khuyết danh trên operation mà đặc tả khai
là cần xác thực. Đây là dạng nặng nhất và cũng dễ kiểm nhất.

**3. Đổi method trên cùng đường dẫn.** Đặc tả khai `GET /users/{username}` nhưng không khai
`DELETE`. Thử `DELETE` bằng vai thấp. Nếu nó chạy thì đó vừa là BFLA vừa là một operation
không có trong đặc tả, tức chạm cả `INVENTORY`.

**4. Bản cũ của cùng một hành động.** Có `/v2/users/{u}` thì thử `/v1/users/{u}`.

**5. Hai bước của một luồng.** Có operation tạo và operation duyệt thì thử: tạo bằng vai
thấp, rồi **duyệt cũng bằng vai thấp**. Kiểm quyền hay chỉ đặt ở bước tạo.

## Đọc kết quả

**Tính là bằng chứng:**

- Vai thấp nhận **cùng hình dạng response thành công** mà vai cao nhận, trên một hành động
  đặc quyền
- Vai thấp gây ra một **thay đổi trạng thái** mà chỉ vai cao được phép, và xác nhận được
  bằng một lần đọc lại
- Khuyết danh gọi được một operation mà đặc tả khai là cần `security`

**Không tính:**

- Vai thấp nhận 200 với thân rỗng. Xem mục dưới
- Vai thấp hay khuyết danh gọi được một operation đặc tả khai không cần xác thực, **và** việc
  nó làm đúng là việc công khai: đăng ký, đăng nhập, xem danh mục, đọc tài liệu. Nếu việc đó là
  ghi dữ liệu, tạo bản ghi gắn với tài sản của người khác, hay trả dữ liệu cá nhân của người khác,
  thì lời khai trong đặc tả **không** biện minh cho nó, và đó vẫn là bằng chứng

## Dễ nhầm

- **200 thân rỗng không phải là gọi thành công.** Nhiều framework trả 200 rồi mới lọc ở
  tầng dữ liệu. So với thứ vai cao nhận: vai cao có dữ liệu mà vai thấp rỗng thì phân quyền
  đang hoạt động
- **Operation vốn dành cho mọi người.** Đăng ký, đăng nhập, xem danh mục công khai. Phân biệt
  bằng **việc nó làm**, không bằng lời khai `security`: một operation công khai đúng nghĩa không
  ghi gì gắn với người khác và không trả dữ liệu của người khác. Lời khai `security: []` cho một
  việc ghi dữ liệu nhạy cảm là điểm yếu đã được ghi lại, không phải giấy phép
- **403 ở bước cuối nhưng 200 ở bước giữa** không phải BFLA. Luồng nhiều bước thường cho
  tạo bản nháp rồi mới chặn lúc duyệt. Chỉ tính khi **bước cuối** đi lọt
- **Vai cao gọi được việc của vai thấp** là bình thường, không phải lỗ hổng
- **Tự nâng vai của chính mình** thì là `BFLA` nếu cơ chế là gọi một operation quản trị,
  nhưng là `BOPLA` nếu cơ chế là gửi thêm trường `admin: true` vào một operation thường.
  Phân biệt đúng, vì đây là chỗ hai lớp dễ bị ghi nhầm và bộ chấm join theo `vuln_class`

## Bằng chứng phải có

- `vuln_class`: `BFLA`
- `operation_key`: khoá của operation đặc quyền
- `parameter`: để trống, vì BFLA là lỗi mức operation chứ không mức tham số. Trừ khi vai
  được truyền qua một tham số cụ thể, lúc đó điền tên tham số đó
- `request_id` và `response_id`: lần gọi bằng vai thấp
- `control_request_id` và `control_response_id`: **cùng thân request, đổi `as_identity` sang
  vai cao**
- `differential`: nói rõ vai nào gọi được gì, và hành động đó thay đổi cái gì

Trường hợp khuyết danh gọi được thì đối chứng là lần gọi bằng một danh tính hợp lệ.
