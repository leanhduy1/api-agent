<!--
TỰ VIẾT. Strix không có file nào cho lớp này ở mức API.

Đã duyệt cả 29 file `vendor/strix/strix/skills/vulnerabilities/`. Có `browser_security.md`
và `header_injection.md` nhưng chúng nhắm vào trình duyệt và vào việc chèn header, không
nhắm vào cấu hình sai của một API. Đây là một trong bốn lớp mà 11 file plan chọn để hở, xem
skills/README.md.
-->

# Cấu hình sai

`vuln_class: MISCONFIGURATION`. OWASP API8.

Lớp gom những chỗ không phải lỗi logic mà là lỗi **thiết lập**. Nó dễ tìm và cũng dễ bị
thổi phồng, nên mục "Dễ nhầm" ở dưới quan trọng hơn mục phép thử.

## Khi nào dùng

Luôn quét một lượt, nhưng đừng tốn nhiều ngân sách. Phần lớn phát hiện của lớp này ở mức
thấp và chúng đọc được từ response bạn đã có sẵn cho lớp khác.

Tín hiệu trong đặc tả:

- **`servers` dùng `http://` chứ không `https://`**
- **Đặc tả khai một operation quản trị hoặc gỡ lỗi**, ví dụ `_debug`, `/env`, `/actuator`
- **`securitySchemes` khai một cơ chế nhưng phần lớn operation không tham chiếu tới nó**
- **Operation nhận nhiều `content-type` khác nhau** cho cùng một việc. Mỗi đường thêm là
  một đường kiểm tra có thể bị bỏ sót

## Phép thử

Lớp này chủ yếu là **đọc lại những gì bạn đã có**, không phải gửi thêm.

**1. Đọc header của response bạn đã nhận.** Dùng `evidence_response` trên các
`response_id` đã có. Tìm:

- Header lộ phiên bản: `Server`, `X-Powered-By`, `X-AspNet-Version`
- Thiếu `X-Content-Type-Options: nosniff` ở chỗ phục vụ nội dung do người dùng gửi
- `Access-Control-Allow-Origin: *` đi kèm `Access-Control-Allow-Credentials: true`. Cặp này
  mới đáng kể, một mình dấu sao thì thường không

**2. Ép lỗi rồi đọc.** Gửi kiểu sai vào một tham số. Thân response có dấu vết ngăn xếp, tên
tệp mã nguồn, hay tên framework kèm phiên bản là bằng chứng chế độ gỡ lỗi đang bật.

Đây là phép thử có giá trị nhất của lớp này.

**3. Method không mong đợi ở mức máy chủ.** Gửi `TRACE`, `OPTIONS`, `CONNECT`. `OPTIONS`
trả về danh sách method là bình thường và đôi khi hữu ích cho `inventory.md`.

**4. Đường quản trị.** `/actuator`, `/env`, `/metrics`, `/debug`, `/console`, `/admin`.
Trùng với `inventory.md`, nhưng ở đó câu hỏi là "có tồn tại không", ở đây là "nó có bật chế
độ không nên bật không".

**5. Xác thực không bắt buộc ở đâu.** Gọi mọi operation bằng danh tính khuyết danh. Chỗ nào
đi lọt mà đặc tả khai `security` thì đó là `BFLA`, còn chỗ nào đặc tả **không** khai
`security` cho một operation rõ ràng nhạy cảm thì đó là lớp này: đặc tả và thực tế đều sai
cùng một chỗ.

## Đọc kết quả

**Tính là bằng chứng:** giá trị cụ thể trong header hoặc thân response. Trích tên header và
giá trị.

**Không tính:** suy đoán về cách triển khai.

## Dễ nhầm

Đây là lớp bị thổi phồng nhiều nhất. Mỗi dòng dưới đây là một cảnh báo sai tránh được:

- **Thiếu header bảo mật, tự nó, là mức thấp.** `X-Frame-Options` thiếu trên một API trả
  JSON gần như không có ý nghĩa, vì không ai nhúng JSON vào iframe
- **`Access-Control-Allow-Origin: *` một mình thường vô hại** trên một API công khai không
  dùng cookie. Nó chỉ đáng kể khi đi cùng `Allow-Credentials: true`, hoặc khi API dùng
  cookie để xác thực
- **Lộ phiên bản là mức thấp**, trừ khi bạn nêu được phiên bản đó có một lỗ hổng đã biết
  **và** chứng minh được nó áp dụng ở đây
- **`http://` trong `servers` của một lab chạy cục bộ** là bình thường. Nêu nó như một ghi
  chú, đừng nộp thành finding
- **Thông báo lỗi dài dòng** chỉ lên trên mức thấp khi nó cho bạn thứ dùng được, ví dụ tên
  bảng dùng cho một phép thử tiêm. Lúc đó nói rõ bạn đã dùng nó vào việc gì
- **Đừng nộp mỗi header thiếu thành một finding riêng.** Gộp thành một, vì bộ chấm join
  theo `(vuln_class, operation_key, parameter)` và nhiều dòng gần như trùng sẽ làm tử số
  của mục 5.2 phình lên bằng những thứ không ai vá

Nếu bạn định nộp một finding lớp này mà không nói được nó giúp làm gì tiếp, hãy nộp
`verdict: de_xuat`.

## Bằng chứng phải có

- `vuln_class`: `MISCONFIGURATION`
- `operation_key`: khoá operation nơi quan sát thấy
- `parameter`: tên header hoặc tên trường liên quan, để trống nếu là cấu hình mức máy chủ
- `request_id` và `response_id`: lần gọi quan sát thấy
- `control_request_id` và `control_response_id`: thường **không cần**, vì lớp này không
  phải khác biệt giữa hai danh tính. Bỏ trống và nói lý do trong `differential`
- `differential`: trích nguyên văn header hoặc đoạn thông báo lỗi, và nói rõ nó cho phép
  làm gì tiếp. Không nói được thì để `verdict: de_xuat`
