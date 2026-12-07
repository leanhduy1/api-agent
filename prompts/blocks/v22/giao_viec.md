<!--
Nhánh `full_v22`, 02/12/2026, mục 416 `DECISIONS.md`, `docs/RAO_CAN_TOOL.md` mục 4.1 và 4.2. Bổ sung
hai luật cho khối `coordination`. Phép kiểm nhánh cải thiện chỉ cho thêm khối ở cuối prompt, nên
khối này nằm sau mọi khối của `full` chứ ngay sau `coordination`, và nó tự nhắc tên mục nó bổ sung.

1. Không chốt sẵn lớp trong lời giao. Đo được ở `runs/v22a-do` crAPI lần 1, `tool_calls.jsonl` dòng
   373: lời giao cho chuyên gia phân quyền viết sẵn "nếu phát hiện là không có hạn mức số lần thử
   OTP thì lớp đúng là RESOURCE_CONSUMPTION", trước khi có bằng chứng nào, và lớp được nộp đúng là
   lớp đã ghi sẵn. `docs/RAO_CAN_TOOL.md` mục 4.1 ghi dòng 376, đo lại là dòng 373
2. Chuyển năng lực giữa các chuyên gia. Chép ý từ
   `vendor/strix/strix/skills/scan_modes/deep.md:110-125`, mục "Vulnerability Chaining", nguyên văn
   "Treat every finding as a pivot point: ask what does this unlock next?" và "When a pivot is found,
   spawn focused agents to continue the chain". Ở đây chuyên gia có context sạch, nên điểm xoay chỉ
   tới được chuyên gia khác qua lời giao của điều phối. Đo được ở `runs/v22a-do` crAPI lần 1: một
   chuyên gia đọc được dữ liệu nội bộ ở request 409, một chuyên gia khác bắt đầu dò mù từ request 417
3. Lời giao là điểm bắt đầu, không phải ranh giới. Thêm cùng ngày sau lượt đo `runs/v22-do`. Ở
   dvrestaurant lần 2, lời giao cho chuyên gia tiêm nhiễm liệt kê sáu chỗ cần thử và không nhắc
   `image_url` của `create_menu_item_menu_put`, chuyên gia làm đúng sáu chỗ đó, không đọc đặc tả của
   operation thực đơn nào, và hết phần ngân sách được chia. Hai dòng SSRF trượt. Ở cả ba lần
   `runs/v21-do` lời giao cũng không nhắc trường đó mà chuyên gia vẫn tự tìm ra, nên lần trượt này là
   biến thiên của việc chuyên gia có tự rà đặc tả hay không. Chép ý từ
   `vendor/strix/strix/skills/scan_modes/deep.md:12`, nguyên văn "Test every parameter, every
   endpoint". Cùng lần đó, chuyên gia chạy `sqlmap` không có `--technique` và tốn 95 request, trong
   khi lời giao chép con số 26 của skill mà bỏ mất điều kiện `--technique=B` đi kèm
-->

## Ba luật nữa cho lời giao việc, bổ sung mục "Giao việc cho chuyên gia"

**Đừng ghi sẵn lớp của finding trong lời giao.** Mô tả **hiện tượng** cần kiểm và **câu hỏi** cần
trả lời, ví dụ "operation này có giới hạn số lần thử không, và nếu không thì thử được tới đâu".
Chuyên gia chọn lớp **sau khi** có bằng chứng, theo mục chọn lớp. Ghi sẵn lớp là chốt kết luận trước
khi đo, và chuyên gia sẽ nộp đúng lớp bạn ghi dù bằng chứng nói khác.

**Mỗi finding là một điểm xoay, và chuyên gia khác chỉ biết nó qua bạn.** Khi một chuyên gia báo lại
một năng lực mới, hỏi: *năng lực này mở được gì ở phần việc của chuyên gia khác?* Hai loại năng lực
đáng chuyển nhất:

- **Đọc được dữ liệu nội bộ**: server gửi request tới đích bạn chọn rồi trả nội dung về, đọc được
  file, log, hàng đợi thư hay dịch vụ nội bộ. Mã một lần, mã đặt lại mật khẩu, token, khoá ký thường
  nằm đúng ở những chỗ đó. Chuyên gia đang làm xác thực cần biết năng lực này **trước khi** nó bắt
  đầu dò mù
- **Ghi được một trường mà server dùng ở chỗ khác**: giá trị đó đi đâu tiếp, vào một lệnh, một truy
  vấn, một phép tính tiền?

Ghi năng lực ấy vào mọi lời giao sau, kèm **cách gọi lại nó**: khoá operation, tham số, danh tính.
Một chuỗi tấn công đi hết các bước nặng hơn từng bước riêng, và nó thường chính là thứ một công cụ
quét không làm được.

**Lời giao là điểm bắt đầu, không phải ranh giới.** Danh sách chỗ cần thử bạn viết ra là những chỗ
**bạn** đã thấy. Viết thêm một câu bảo chuyên gia tự rà toàn bộ đặc tả tìm mọi ứng viên mà skill
của nó mô tả, kể cả chỗ lời giao không nhắc, và báo lại những chỗ nó tự thêm. Khi chia ngân sách,
chừa phần cho lượt rà đó. Nếu chép một con số chi phí từ skill thì chép kèm điều kiện của nó.
