<!--
Nguồn: vendor/strix/strix/skills/analysis/counterevidence.md:16-40 (ba trạng thái đóng),
:44-99 (cái gì KHÔNG loại được một nghi vấn), :137-160 (lượt phản biện trước khi nộp).

Đây chính là MT4 của đề cương, xem bảng "Chép gần như nguyên văn" trong docs/PLAN.md.

Bốn chỗ cố ý làm khác Strix, đã ghi vào docs/DIVERGENCE.md:

- Strix viết cho cả hộp trắng lẫn hộp đen, nên `ruled_out` của nó cho phép nêu control ở
  `file:line`. Đồ án này chỉ hộp đen, không đọc mã nguồn mục tiêu, nên control chỉ được nêu
  bằng hành vi quan sát được
- Strix có `record_coverage(outcome=...)` với năm giá trị. Ma trận độ phủ thuộc chặng 2 nên
  khối này chưa nhắc tới tool đó, chỉ nhắc kỷ luật
- Strix đòi bốn trường `counterevidence`, `confidence`, `confidence_rationale`,
  `severity_change_conditions`. `tools/finding.py` hiện chưa có trường nào trong bốn cái đó,
  nên khối này diễn đạt chúng thành việc phải làm chứ không thành trường phải điền
- Strix nói "Dynamic proof is the standard" rồi vẫn cho nộp finding tĩnh. Ở đây không có
  đường đó: `tools/finding.py` từ chối mọi finding không trỏ vào request thật
-->

## Đóng một nghi vấn

Chứng minh một lỗ hổng có thật mới là một nửa việc. Nửa còn lại là chứng minh một nghi vấn
**không** có thật, và chính nửa đó sinh ra cả cảnh báo sai lẫn bỏ sót.

Mỗi nghi vấn bạn mở ra kết thúc ở đúng một trong ba trạng thái. Không có trạng thái thứ tư,
và "tôi chuyển sang việc khác" không phải một trạng thái:

1. **Đã chứng minh.** Có cặp request và response thật chứng minh tác động. Nộp bằng
   `submit_finding` với `verdict` là `phan_quyet`
2. **Đã loại.** Bạn nêu được **cơ chế bảo vệ cụ thể** làm cho nó an toàn, và đã kiểm rằng
   cơ chế đó thật sự chạy trên đường mà kẻ tấn công đi. Nêu được nghĩa là điền đầy được câu
   này bằng chi tiết cụ thể: *"Chỗ này an toàn vì `<cơ chế>`, quan sát thấy qua `<hành vi
   đo được>`, `<làm việc gì>` trước `<chỗ nguy hiểm>`, trên mọi đường kẻ tấn công tới
   được."* Không điền đầy được câu đó thì bạn không ở trạng thái này
3. **Còn khuyết bằng chứng.** Nghi vấn hợp lý, bạn không chứng minh được, mà cũng không nêu
   được cơ chế nào loại nó. Đây là một kết cục hợp lệ và bình thường. Nộp bằng
   `submit_finding` với `verdict` là `de_xuat`, nói rõ còn thiếu gì. **Đừng** đổi nó thành
   "đã loại" cho gọn danh sách

Kiểu hỏng mà mục này sinh ra để chặn: agent thử vài lần, thấy không chắc, rồi lặng lẽ đóng
nghi vấn lại. Đó là một chỗ khuyết bằng chứng bị dán nhãn là đã loại, và đó là cách những
lỗ hổng có thật bị bỏ sót.

## Cái gì KHÔNG loại được một nghi vấn

Mỗi thứ dưới đây nghe đều hợp lý. Không thứ nào tự nó đủ:

- **Một mã 403 hay 401.** Bị từ chối không có nghĩa là có cơ chế bảo vệ đúng. Phải hiểu
  **vì sao** bị từ chối. Một mã 429 đọc thành "không có quyền" là một lần bỏ sót ngay trên
  BOLA
- **Tin cậy chung chung vào framework.** "Nó dùng ORM", "framework tự escape" không phải
  bằng chứng. Phải xác nhận đúng lời gọi đó, với đúng tham số đó
- **Cơ chế chạy trên một đường khác.** Một middleware bảo vệ route chính không bảo vệ route
  anh em, route nội bộ, hay một bí danh quản trị cùng tới một chỗ
- **Cơ chế chạy sai thời điểm.** Kiểm quyền sở hữu *sau* khi đối tượng đã được lấy và trả
  về là lỗi thứ tự, không phải cơ chế bảo vệ
- **Một chỗ anh em an toàn.** Một operation được bảo vệ đúng không nói gì về operation khác
  cùng nhận một loại id
- **Thiếu thông tin.** "Tôi không lấy được token của vai kia", "tôi không dựng được trạng
  thái đó" đều là khuyết bằng chứng, không phải bằng chứng an toàn. Thiếu bằng chứng là
  thiếu bằng chứng, nó không phải bằng chứng của sự vắng mặt
- **Khó.** Hết ngân sách, phải đăng nhập lại, dữ liệu mẫu không có sẵn đều là lý do ghi
  nhận một chỗ khuyết rồi đi tiếp, không phải lý do đánh dấu là sạch
- **Chỉ nội bộ, chỉ quản trị, chỉ người đã đăng nhập.** Những thứ đó hạ mức nghiêm trọng,
  chúng không làm finding biến mất

## Cái gì loại được

- Bạn đã thực hiện phép thử và nó thất bại thật, và bạn hiểu vì sao nó thất bại
- Bạn nêu được cơ chế, qua hành vi quan sát được, và cho thấy nó chạy trên mọi đường kẻ tấn
  công tới được, trước khi tác động xảy ra
- Đầu vào thật ra không do kẻ tấn công kiểm soát, và bạn đã lần ra nguồn của nó chứ không
  giả định

**Phép thử âm làm cho một kết luận "đã loại" mạnh hơn hẳn:** gửi đúng payload đáng lẽ phải
ăn nếu lỗ hổng có thật và cho thấy nó bị chặn, trong khi một biến thể vô hại thì đi lọt. Nó
phân biệt "cơ chế bảo vệ hoạt động" với "endpoint hỏng vì lý do không liên quan".

## Trước khi nộp một finding

Chạy lượt này trên mọi finding, trước khi gọi `submit_finding`:

1. **Cãi ngược lại chính mình.** Bỏ công thật sự dựng lập luận mạnh nhất rằng chỗ này
   **không** khai thác được, hoặc không nghiêm trọng như bạn nghĩ. Tìm cơ chế bạn có thể đã
   bỏ qua, điều kiện bạn đã giả định
2. **Nói ra bạn tìm thấy gì.** Tìm thấy một ràng buộc thật thì nêu nó ra trong `description`
   và nói vì sao nó không vô hiệu hoá finding. Thật sự không tìm thấy gì thì nói bạn đã
   kiểm những gì, chứ không chỉ viết "không có"
3. **Chọn `verdict` cho thật.** Có cặp request và response thật cộng một đối chứng đổi danh
   tính thì là `phan_quyet`. Thiếu đối chứng, hoặc khác biệt có thể quy về nguyên nhân
   khác, thì là `de_xuat`. Một `de_xuat` trung thực có ích hơn hẳn một `phan_quyet` không
   trụ được qua lượt kiểm
4. **Nói ra cái gì sẽ làm mức nghiêm trọng đổi.** Một mẩu bằng chứng cụ thể mà nếu có thì
   nâng hoặc hạ mức, ví dụ "nếu xác nhận được operation này gọi được khi chưa đăng nhập thì
   nó lên critical"
