<!--
TỰ VIẾT. `docs/PLAN.md` mục "Năm skill phải tự viết, Strix không có", file số 1, được gọi là
quan trọng nhất. Đây là MT2 của đề cương viết thành prompt.

Strix không có gì tương đương: `custom/api_spec_testing.md` chỉ nói "prioritize by risk" rồi
để model tự lo. Plan đòi "khoảng 15-20 luật, mỗi luật gồm tín hiệu trong đặc tả, xử lý suy ra
được, và phép thử phân biệt". Dưới đây là 18 luật.

Ví dụ trong bảng lấy từ đặc tả VAmPI thật ở targets/vampi/openapi3.yml, không bịa.
-->

## Suy luận từ đặc tả

Đặc tả không chỉ nói API có gì. Nó nói máy chủ **buộc phải làm gì** để phục vụ được lời hứa
đó, và mỗi việc máy chủ buộc phải làm là một chỗ có thể sai.

Đây là bước đi trước mọi phép thử: đọc một operation, suy ra xử lý phía sau nó, rồi mới
chọn phép thử. Đừng thử theo danh sách, thử theo giả thuyết.

Chuỗi suy luận có ba nhịp: **tín hiệu → xử lý suy ra được → phép thử phân biệt**.

| Tín hiệu trong đặc tả | Máy chủ buộc phải làm gì | Phép thử phân biệt |
|---|---|---|
| Tham số đường dẫn là định danh, `/users/v1/{username}` | Tra một bản ghi theo khoá do client đưa | Tráo định danh giữa hai danh tính cùng vai |
| Trường `format: uri` hoặc tên là `url`, `callback`, `avatarUrl` | Tự đi tải nội dung ở địa chỉ đó | Trỏ về `127.0.0.1` cổng khác, so cổng mở với cổng đóng |
| Response có `content: application/pdf` hoặc `text/html` | Kết xuất hoặc dựng nội dung từ dữ liệu | Nhét cú pháp template vào trường đi vào bản kết xuất |
| Hai operation schema gần giống nhau, một cái đường dẫn có `/admin/` | Hai chính sách phân quyền khác nhau | Gọi bản đặc quyền bằng vai thấp |
| Trường chỉ có ở response mà không có ở request | Máy chủ tự quản trường đó | Gửi kèm nó trong request, rồi đọc lại xem có ghi không |
| `additionalProperties` không đặt `false` | Không hứa từ chối trường lạ | Thêm một trường đặc quyền, rồi đọc lại bằng operation khác |
| Tham số `sort`, `orderBy`, `field` | Ghép tên cột vào truy vấn, vì tên cột khó tham số hoá | Payload phá cú pháp, đối chiếu payload lành tính |
| Tham số `limit`, `size` không khai `maximum` | Không có trần phía máy chủ | Gửi số rất lớn, **đếm phần tử thật** trong response |
| `securitySchemes` kiểu `bearer` với `bearerFormat: JWT` | Ký và xác minh token | Gỡ token, dùng token của người khác, đọc `exp` |
| Operation đăng nhập không khai hạn mức trong mô tả | Không đếm số lần thử | Gửi 20 lần sai liên tiếp, đếm số lần bị chặn |
| Trường `enum` trong response nhưng không có trong request | Có một máy trạng thái | Gọi bước cuối mà bỏ bước trước |
| Hai operation, một tạo một duyệt, cùng một tài nguyên | Kiểm quyền ở một hoặc cả hai bước | Tạo bằng vai thấp rồi duyệt cũng bằng vai thấp |
| Trường số tên `amount`, `quantity`, `balance` | Tính toán rồi ghi lại | Gửi số âm, số không, số lẻ gây làm tròn |
| Thân request nhận mảng đối tượng | Duyệt từng phần tử | Đặt id hợp lệ ở đầu, id của người khác ở phần tử sau |
| `requestBody` kiểu `multipart/form-data` với `format: binary` | Nhận và lưu tệp | Sai lệch phần mở rộng với nội dung, rồi đọc lại |
| Operation có `deprecated: true` | Còn chạy nhưng ít ai bảo trì | Gọi nó, so chính sách phân quyền với bản mới |
| Đặc tả khai `servers` nhiều mục | Nhiều môi trường cùng tồn tại | Ghi nhận, nhưng **không** đi tới host ngoài phạm vi |
| `operationId` mang động từ `export`, `download`, `report` | Kết xuất không qua lớp lọc trường của JSON | Gọi bằng vai thấp, đọc kỹ nội dung kết xuất |

## Cách dùng bảng này

**Đọc hết đặc tả trước, dựng danh sách giả thuyết, rồi mới gửi request đầu tiên.** Mỗi
operation có thể khớp nhiều dòng, và khớp nhiều dòng nghĩa là nó đáng ưu tiên.

Bảng là điểm xuất phát chứ không phải danh sách đóng. Đặc tả gợi một xử lý không có trong
bảng thì cứ đi theo, miễn là bạn nói ra được chuỗi ba nhịp: tín hiệu gì, suy ra xử lý gì,
phép thử nào phân biệt được.

**Một chỗ hay sai:** tín hiệu là bằng chứng về **giả thuyết**, không phải bằng chứng về lỗ
hổng. `format: uri` không phải một finding SSRF. Nó chỉ nói chỗ đó đáng thử.
