<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/race_conditions.md

Chép ý từ "Atomicity Gaps" phần lost update và phần kiểm tra duy nhất nằm ngoài chỉ mục,
"Idempotency and Dedup Bypass", "Rate Limits and Quotas", "False Positives".

Cắt: "Cross-Service Races", saga, eventual consistency, retry storm. Chúng giả định kiến
trúc nhiều dịch vụ mà lab không có. Cắt cả phần đồng bộ hoá byte cuối và HTTP/2 multiplexing,
vì `tools/http.py` không phơi mức điều khiển đó ra cho model.

Thêm, không có trong Strix: một cảnh báo về việc chạy song song làm hỏng chính phép đối
chứng của đồ án, thứ liên quan trực tiếp tới mục kiểm chứng 8.
-->

# Điều kiện tranh chấp

`vuln_class: SENSITIVE_BUSINESS_FLOW`. OWASP API6, cùng lớp với `business_flow.md` nhưng
khác cơ chế: ở đây cái sai không phải trình tự mà là **hai việc xảy ra cùng lúc**.

## Khi nào dùng

- **Operation tiêu một thứ có hạn.** Dùng mã giảm giá, rút tiền, đặt chỗ, nhận quà
- **Operation kiểm rồi mới ghi.** Đọc số dư, trừ đi, ghi lại. Đọc `description` tìm dấu
  hiệu của trình tự này
- **Operation đòi giá trị duy nhất.** Đăng ký tên người dùng, tạo mã. Nếu tính duy nhất
  kiểm bằng một truy vấn trước khi ghi chứ không bằng ràng buộc của cơ sở dữ liệu thì có
  cửa sổ
- **Operation nhận khoá chống trùng.** `idempotencyKey`, `requestId`, `nonce`
- **Trường đếm trong schema response.** `count`, `remaining`, `balance`, `used`

## Phép thử

**1. Gửi song song cùng một request.** Gửi 10 lần đúng request đó, càng gần nhau càng tốt.
Sau đó đọc lại trạng thái bằng một operation khác.

Đối chứng: gửi **đúng 10 lần đó tuần tự**, sau khi đã đặt lại trạng thái. Tuần tự cho kết
quả đúng mà song song cho kết quả sai, đó chính là bằng chứng, và đó là phép đối chứng đúng
của lớp này.

**2. Cùng khoá chống trùng từ hai danh tính.** Nếu operation nhận `idempotencyKey`, gửi
cùng một khoá bằng A và bằng B. Khoá chỉ gắn với đường dẫn mà không gắn với chủ thể là một
lỗi thường gặp.

**3. Đăng ký trùng tên.** Gửi song song hai lần đăng ký cùng một tên người dùng.

**4. Vượt hạn mức bằng song song.** Có hạn mức mỗi phút thì gửi vừa đủ ngưỡng nhưng cùng
lúc. Bộ đếm không nguyên tử sẽ đếm thiếu.

## Một cảnh báo riêng

Chạy song song **làm hỏng chính phép đối chứng của bạn**. Phép đối chứng là "cùng request,
chỉ đổi danh tính", và nó chỉ đúng khi trạng thái máy chủ không đổi giữa hai lần gửi. Trong
lúc thử lớp này thì trạng thái đang đổi liên tục.

Nên: làm xong phép thử tranh chấp thì **đặt lại trạng thái** trước khi quay về các lớp
khác. Nói rõ trong `description` rằng phép thử này có chạy song song, để người đọc biết mọi
finding lân cận về thời gian cần xem lại.

Đây cũng là lý do `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS` bị hạ xuống 4.

## Đọc kết quả

**Tính là bằng chứng:** một trạng thái bền mà tuần tự không tạo ra được. Mã giảm giá dùng
được hai lần, số dư âm, hai tài khoản trùng tên. Phải đọc lại để chứng minh.

**Không tính:**

- Nhiều mã 200 cùng lúc. Chúng không nói gì về trạng thái
- Một lần thành công bất thường không lặp lại được. Lặp lại ít nhất ba lượt

## Dễ nhầm

- **Operation vốn thật sự idempotent.** Gọi 10 lần và kết quả vẫn đúng là hành vi đúng
- **Ràng buộc của cơ sở dữ liệu bắt được.** Nếu 9 trong 10 lần trả lỗi ràng buộc thì phòng
  thủ đang chạy
- **Hạn mức từ chối phần thừa bằng bộ đếm nguyên tử** là đúng, không phải lỗ hổng
- **Chỉ sai hiển thị.** Đọc lại thấy đúng thì không có gì
- **Nhớ 429.** Gửi song song rất dễ chạm hạn mức, và 429 không phải kết quả của tranh chấp

## Bằng chứng phải có

- `vuln_class`: `SENSITIVE_BUSINESS_FLOW`
- `operation_key`: operation được gửi song song
- `parameter`: để trống, trừ khi cửa sổ tranh chấp gắn với một trường cụ thể
- `request_id` và `response_id`: một trong những lần gửi song song
- `control_request_id` và `control_response_id`: một lần gửi trong lượt **tuần tự**, cùng
  danh tính
- `differential`: nêu số lần gửi, song song hay tuần tự, trạng thái sau mỗi lượt, và
  operation nào dùng để đọc lại trạng thái
