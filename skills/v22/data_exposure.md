<!--
BIẾN THỂ CỦA `skills/data_exposure.md` CHO NHÁNH `full_v22`, 02/12/2026, mục 416 `DECISIONS.md`,
`docs/RAO_CAN_TOOL.md` mục 3.2. Bản gốc chỉ coi là ứng viên hai loại trường: trường đặc tả không khai,
và trường thông tin cá nhân. Nó bỏ sót loại thứ ba mà `vendor/strix/strix/skills/vulnerabilities/
information_disclosure.md:14-35` liệt rõ: chi tiết cài đặt nội bộ (cấu hình, đường dẫn, tham số của
công cụ phía server). Loại này lọt qua cả hai tiêu chí cũ khi đặc tả có khai trường và trường không
phải thông tin cá nhân. Bản này thêm loại thứ ba và sửa mục "Dễ nhầm" cho khớp.
-->
<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/information_disclosure.md

Chép ý từ phần liệt kê loại dữ liệu nhạy cảm, phần thông báo lỗi chi tiết, phần trường
thừa trong response, và phần phân biệt cái gì đáng báo cáo.

Cắt: lộ thông tin qua file JS của client, qua Git metadata, qua subdomain, qua header của
máy chủ web, và phần OSINT. Chúng nhắm vào một ứng dụng web đầy đủ, còn đồ án chỉ có bề
mặt REST theo đặc tả. Lý do cắt chung ghi ở skills/README.md.

Thêm, không có trong Strix: mục "Khi nào dùng" dựa trên phép so schema response của đặc tả
với response thật, một phép so chỉ làm được khi có đặc tả. Đây cũng là chỗ đồ án mạnh hơn
một công cụ quét thông thường, nên nó đáng viết vào chương 3.
-->

# Lộ dữ liệu thừa

`vuln_class: BOPLA`. OWASP API3, nửa đọc. Nửa ghi là `mass_assignment.md`.

Luật một câu: máy chủ phải lọc trường trước khi trả về, không được đẩy cả bản ghi ra rồi
trông chờ client tự giấu.

## Khi nào dùng

- **So schema response trong đặc tả với response thật.** Trường nào **có thật mà đặc tả
  không khai** là ứng viên ngay. Phép so này là thứ chỉ làm được khi có đặc tả, và nó là
  đường vào rẻ nhất của lớp này
- **Operation trả về đối tượng người dùng.** `/users`, `/me`, `/profile`. Kiểm xem có
  `password`, `hash`, `token`, `email`, `phone`, `ssn`, `address` không
- **Trường lộ chi tiết cài đặt nội bộ, kể cả khi đặc tả có khai.** Tham số dòng lệnh của một công
  cụ phía server, đường dẫn file, tên host hay cổng nội bộ, chuỗi cấu hình, phiên bản thư viện.
  Đặc tả khai trường đó chỉ chứng tỏ server **trả** nó, không chứng tỏ client **nên thấy** nó.
  Một trường như vậy còn hay là đầu vào của một lệnh phía server, nên thấy nó trong response thì
  thử luôn xem nó có **ghi** được không, xem `mass_assignment.md`
- **Operation danh sách.** Chúng hay trả về nhiều trường hơn cần, vì cùng dùng một bộ tuần
  tự hoá với operation chi tiết
- **Đường dẫn mang dấu hiệu gỡ lỗi.** `_debug`, `/debug`, `/internal`, `/trace`, `/status`,
  `/health`, `/metrics`, `/actuator`
- **Tham số mở rộng trường.** `fields`, `include`, `expand`, `select`. Chúng có thể mở ra
  trường mà đường mặc định đã lọc
- **Operation báo lỗi.** Gửi thân request sai kiểu và đọc kỹ thông báo lỗi

## Phép thử

**1. Đọc kỹ mọi response, phép thử gốc.** Lớp này không cần payload đặc biệt. Gọi operation
đúng cách rồi **đọc hết thân response**, so với schema mà đặc tả khai.

Chú ý: tool HTTP cắt thân response ở một ngưỡng. Dùng `evidence_response` với
`response_id` để đọc phần còn lại. Một trường nhạy cảm nằm ở cuối một danh sách dài sẽ bị
bỏ sót nếu chỉ đọc phần đầu.

**2. Gọi bằng danh tính thấp nhất.** Gọi operation danh sách bằng danh tính thường và xem
nó trả về gì về người khác. Đây là chỗ lớp này giao với `BOLA`: nếu trường thừa là **dữ
liệu của người khác** thì cân nhắc `BOLA`, nếu là **trường thừa của chính mình** thì là
`BOPLA`.

**3. Ép lỗi.** Gửi kiểu sai, thiếu trường bắt buộc, gửi chuỗi rất dài. Đọc thông báo lỗi
tìm tên bảng, câu truy vấn, đường dẫn file, phiên bản thư viện, dấu vết ngăn xếp.

**4. Thử đường gỡ lỗi.** Nếu đặc tả khai một operation có `_debug` hay tương tự thì gọi nó
bằng mọi danh tính, gồm cả khuyết danh.

**5. Mở rộng trường.** Nếu có tham số `fields` hay `include`, thử yêu cầu những trường mà
đặc tả không khai trong response.

## Đọc kết quả

**Tính là bằng chứng:** response chứa một giá trị **nhạy cảm cụ thể** mà danh tính gọi
không nên thấy. Trích đúng tên trường và mô tả loại giá trị trong `differential`.

**Không tính:** đoán rằng một trường có thể nhạy cảm. Phải có giá trị thật trong response.

## Một luật về chính báo cáo của bạn

**Đừng chép giá trị nhạy cảm vào `title` hay `description`.** Nêu **tên trường** và loại
dữ liệu, ví dụ "response của operation này chứa trường `password` của mọi người dùng". Giá
trị thật đã nằm trong kho bằng chứng và tra lại được bằng `response_id`, nên chép nó lần
nữa chỉ làm nó lan ra file báo cáo.

## Dễ nhầm

- **Trường thừa nhưng không nhạy cảm** không đáng một finding. `createdAt` thừa ra thì đó
  là chức năng. Chi tiết cài đặt nội bộ thì **có** nhạy cảm dù không phải thông tin cá nhân,
  vì nó cho kẻ tấn công biết server chạy gì và nhận đầu vào gì
- **Dữ liệu công khai theo thiết kế.** Tên hiển thị và ảnh đại diện của người dùng khác
  thường là công khai. Đọc `description` của operation trước
- **Thông báo lỗi dài dòng, tự nó, là mức thấp.** Nó chỉ lên cao khi nêu được nó giúp làm
  gì tiếp, ví dụ tên bảng dùng cho một phép thử tiêm
- **Email của chính mình trong response của chính mình** là bình thường
- **Hash mật khẩu khác mật khẩu rõ**, nhưng cả hai đều đáng báo. Nói rõ là cái nào
- **Đặc tả không khai một trường không có nghĩa trường đó nhạy cảm.** Nhiều đặc tả viết
  thiếu. Câu hỏi là danh tính gọi có nên thấy nó không, không phải đặc tả có khai không

## Bằng chứng phải có

- `vuln_class`: `BOPLA`
- `operation_key`: khoá của operation trả về dữ liệu thừa
- `parameter`: **tên trường bị lộ**. Bắt buộc, vì bộ chấm join trên nó
- `request_id` và `response_id`: lần gọi thấy được trường đó
- `control_request_id` và `control_response_id`: lần gọi bằng danh tính đáng lẽ được thấy,
  để cho thấy khác biệt. Nếu lỗ hổng là "ai cũng thấy được thứ không ai nên thấy", ví dụ
  trường `password`, thì không có đối chứng nào có nghĩa. Lúc đó bỏ trống cặp đối chứng,
  nộp `verdict: phan_quyet` nếu giá trị nhạy cảm là rõ ràng, và nói trong `differential`
  vì sao lớp lỗ hổng này không cần đối chứng đổi danh tính
- `differential`: tên trường, loại dữ liệu, và danh tính nào thấy được nó
