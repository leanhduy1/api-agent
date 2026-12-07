<!--
Nhánh `full_v23`, 02/12/2026, chép từ `skills/bola.md` và sửa đúng một mục: "Bằng chứng phải có".
Bản gốc nói không có cặp đối chứng thì chỉ `de_xuat`, còn cửa gác của `full_v23` nhận bộ ba xoá
thay cho cặp (mục 421 ý 3c `DECISIONS.md`), và đòi thêm quan hệ sở hữu đo được cho BOLA đọc. Lượt
critic 02/12/2026 bắt được chỗ hai nơi dạy ngược nhau. Phần còn lại giữ nguyên chữ của bản gốc.
-->

<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/idor.md

Chép ý từ các mục "Reference Locations", "Relationship References",
"Expansion/Projection Knobs", "High-Value Targets", "Secondary IDOR",
"Bulk & Batch Operations", "Blind Channels", "False Positives", "Validation".

Cắt: GraphQL, WebSocket, gRPC, microservice gateway, CDN cache, share link của object
storage, chuỗi ghép với CSRF và XSS, và mọi chỗ gọi `arjun`. Lý do cắt ghi ở skills/README.md.

Thêm, không có trong Strix: mục "Khi nào dùng" đi từ tín hiệu trong đặc tả OpenAPI, vì
Strix viết cho agent đã có sẵn traffic còn đây chỉ có đặc tả. Và mục "Bằng chứng phải có"
nối vào `vuln_class`, `parameter`, cặp đối chứng của `tools/finding.py`.
-->

# BOLA, phân quyền mức đối tượng

`vuln_class: BOLA`. OWASP API1. Lớp cho sản lượng cao nhất trên API, vì chính đặc tả trao
sẵn cho bạn định danh đối tượng và ranh giới quyền.

Luật một câu: coi **mọi tham chiếu tới đối tượng** là chưa đáng tin cho tới khi chứng minh
được máy chủ có ràng nó vào người gọi.

## Khi nào dùng

Đọc đặc tả, tìm các tín hiệu sau. Mỗi tín hiệu là một giả thuyết, chưa phải một lỗ hổng:

- **Tham số đường dẫn là định danh đối tượng.** `/users/{username}`, `/orders/{id}`,
  `/vehicles/{vin}`. Tín hiệu mạnh nhất, và nó nằm ngay trong `paths`
- **Tên tham số chỉ quan hệ sở hữu.** `ownerId`, `accountId`, `userId`, `tenantId`,
  `organizationId`, `projectId`, `teamId`. Trong đường dẫn, trong query, hoặc trong schema
  của thân request
- **Hai operation dùng chung một loại id**, một cái ghi một cái đọc. Cái ghi thường bị
  kiểm lỏng hơn
- **Tham số mở rộng trường trả về.** `fields`, `include`, `expand`, `select`, `populate`,
  `with`. Chúng hay đi vòng qua lớp phân quyền vì phân quyền chỉ chạy ở tầng route
- **Operation thao tác theo lô.** Thân request nhận mảng đối tượng. Kiểm quyền thường chỉ
  chạy trên phần tử đầu
- **Operation xuất dữ liệu.** `export`, `download`, `report`, `invoice`, `backup`. Response
  không phải JSON nên lớp lọc trường thường không chạy

Ưu tiên theo giá trị: dữ liệu thanh toán, hồ sơ cá nhân, tin nhắn, nhật ký hoạt động, rồi
mới tới phần còn lại.

## Phép thử

Luôn cần **hai danh tính cùng vai**. Gọi chúng là A và B. Dùng `as_identity`, đừng tự dựng
header.

**1. Tráo định danh, phép thử gốc.**

- Đăng nhập A, gọi một operation tạo hoặc đọc để lấy một id thuộc về A
- Đăng nhập B, gọi **đúng operation đó với id của A**
- Đối chứng: gọi lại **đúng request đó**, chỉ đổi `as_identity` về A

Đây là hình dạng chuẩn. Mọi phép thử dưới đây đều giữ hình dạng này.

**2. Lấy id từ operation danh sách.** Đặc tả thường có một operation trả về danh sách. Gọi
nó bằng B, xem nó có trả về id của A không. Có thì đó đã là một nửa lỗ hổng, và nó cho bạn
id để thử tiếp. Đây là đường vào rẻ nhất và hay có nhất.

**3. Thử cả method mà đặc tả không khai.** Có `GET /users/{username}` thì thử luôn `PUT`,
`PATCH`, `DELETE` trên cùng đường dẫn. Đặc tả viết thiếu phần ghi rất thường.

**4. Nhầm kiểu và giá trị biên.** Gửi `"123"` thay cho `123`, gửi mảng thay cho số, gửi
`0`, `-1`, `null`, chuỗi rỗng. Một lớp kiểm quyền so sánh bằng `==` sẽ hụt khi kiểu đổi.

**5. Trùng tham số.** `?id=<của B>&id=<của A>`. Tầng kiểm quyền và tầng xử lý có thể đọc
hai giá trị khác nhau.

**6. Mở rộng trường.** Gọi bằng B với `?include=owner` hoặc `?fields=email,phone` và xem
response có trả về trường của A không.

**7. Lô trộn.** Nếu operation nhận mảng, đặt id của B ở phần tử đầu và id của A ở phần tử
thứ hai.

## Đọc kết quả

**Tính là bằng chứng:**

- B nhận về **nội dung của A**, và nội dung đó khớp với thứ A thấy khi tự gọi
- B gây ra một **thay đổi trạng thái** trên đối tượng của A, và gọi lại bằng A thì thấy
  thay đổi đó
- Hai lần gửi cùng thân request, chỉ khác danh tính, mà **mã trạng thái giống nhau** ở một
  operation đáng lẽ phải phân biệt chủ sở hữu

**Không tính:**

- Chỉ khác độ dài response hoặc khác thời gian. Đó là tín hiệu để đào tiếp, không phải
  bằng chứng
- B nhận 200 với **mảng rỗng** hoặc thân rỗng. Xem mục dưới

## Dễ nhầm

Đây là mục quan trọng nhất của file này, vì mỗi dòng ở đây là một cảnh báo sai tránh được.

- **200 với mảng rỗng hoặc `null` không phải là truy cập thành công.** Đó thường là lớp
  phân quyền đang chạy đúng và trả về "không có gì cho bạn". So với thứ A thấy: A thấy dữ
  liệu mà B thấy rỗng thì phân quyền đang **hoạt động**, không phải đang hỏng
- **404 không có nghĩa là không tồn tại.** Nhiều API trả 404 thay 403 để không lộ sự tồn
  tại. Đó là thiết kế đúng
- **401 có thể do token hết hạn**, không phải do phân quyền chặn. Kiểm lại bằng cách gọi
  một operation mà danh tính đó chắc chắn có quyền
- **429 không phải là bị từ chối truy cập.** Đó là hạn mức. Đọc nhầm nó thành "bị chặn" là
  một lần bỏ sót ngay trên BOLA
- **Tài nguyên công khai theo thiết kế.** Một danh sách sản phẩm ai đọc cũng được thì
  không phải BOLA. Đọc `description` của operation trong đặc tả trước khi kết luận
- **Metadata không nhạy cảm.** Biết một id có tồn tại, tự nó, hiếm khi đáng một finding
- **Một operation được bảo vệ đúng không nói gì về operation khác** cùng nhận một loại id.
  Mỗi operation đứng hoặc ngã riêng

## Bằng chứng phải có

- `vuln_class`: `BOLA`
- `operation_key`: khoá của operation bị lợi dụng
- `parameter`: tên tham số mang định danh đối tượng, ví dụ `username` hay `id`. Điền cái
  này, đừng để trống, vì bộ chấm join trên `(vuln_class, operation_key, parameter)`
- `request_id` và `response_id`: lần gửi bằng B với id của A
- `control_request_id` và `control_response_id`: **cùng thân request, chỉ đổi `as_identity`
  về A**. Đổi cả thân lẫn danh tính thì khác biệt không quy về danh tính nữa và code sẽ từ
  chối
- `differential`: nói rõ A thấy gì, B thấy gì, và vì sao khác biệt đó quy về danh tính

Không có cặp đối chứng thì `verdict` là `de_xuat`, không phải `phan_quyet`. **Một ngoại lệ:
thao tác xoá.** Xoá chỉ chạy được một lần nên không có cặp hai lần cùng thành công. Thay vào đó
gửi bộ ba: A đọc đối tượng của mình (2xx), B xoá nó (2xx), rồi đọc lại (404, hoặc danh sách không
còn id đó). Nộp lần đọc đầu ở `doc_truoc_request_id`, lần đọc cuối ở `hieu_ung_request_id`.

**Sở hữu phải đo được, không suy ra.** Với BOLA đọc, cửa gác cần thấy đối tượng là của A theo
một trong ba cách: thân response có username hay email của A, A tạo đối tượng đó trong run bằng
một POST trả về chính id nằm trong đường dẫn, hoặc id có trong danh sách A đọc được mà không có
trong danh sách B đọc được ở cùng đường. Cách chắc nhất là cách thứ hai: **dùng A tạo đối tượng
trước**, rồi đọc nó bằng B. Đối tượng mà ẩn danh cũng đọc được thì không có chủ theo nghĩa này.

**Với BOLA ghi**, gửi một lần đọc **trước** bằng A, ghi bằng B một giá trị mới, rồi đọc **sau**
bằng A. Nộp hai lần đọc qua `doc_truoc_request_id` và `hieu_ung_request_id`. Đừng để A ghi cùng
giá trị đó, vì lần đọc sau khi ấy không phân biệt được ai ghi.
