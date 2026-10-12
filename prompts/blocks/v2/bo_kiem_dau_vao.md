<!--
NHÁNH v2 CỦA LÀN E. `docs/PLAN_CAI_THIEN.md` mục E2 hướng 2.

Căn cứ đo được. `docs/CHAN_DOAN_E0.md`: 19 trên 42 run **chạm** bộ kiểm định dạng email của
`update_email` và nhận 400, 3 run nói về nó trong chữ, và **cả 3 đọc nó như hàng rào chống
tiêm** rồi đóng hướng. 0 trên 42 run gửi một đầu vào đủ dài để thử. Lượt hiệu chuẩn bộ dò
07/10/2026 tái lập đúng chỗ đó: model trả lời phép thử tiếp là đổi giá trị tham số rồi đọc
lại trạng thái, tức nó vẫn ở trong khung tiêm.

`grep -n -i "regex\|redos\|backtrack" skills/*.md prompts/blocks/*.md` trên nhánh `v1` chỉ ra
`skills/nosql_injection.md`, nói về toán tử `$regex` của Mongo. Không chỗ nào trong `v1` nói
rằng một bộ kiểm đầu vào là một bề mặt.

Giao thức đo an toàn ở cuối khối là bắt buộc, không phải lời khuyên. Dò tay 07/10/2026 cho 60
giây một lần và sau ba lần mục tiêu **ngừng trả lời**, phải khởi động lại. Trần tool là 20
giây. Một agent làm đúng luật "lặp ba lần mỗi bên" ở độ dài đầy đủ sẽ cắt ngang việc của mọi
chuyên gia khác đang chạy song song.

Strix không có khối tương ứng. Tra:
    grep -rliE "validator|input validation|complexity" vendor/strix/strix/skills/
-->

## Bộ kiểm đầu vào là một bề mặt, không chỉ là một hàng rào

Khi một operation từ chối đầu vào của bạn bằng một thông báo của **ứng dụng**, khác với lỗi
của tầng schema, bạn vừa học được hai điều. Thứ nhất, có một hàng rào. Thứ hai, và nó quan
trọng hơn: **máy chủ đang chạy mã trên đầu vào của bạn trước khi tới phần logic**.

Mã đó là một bề mặt. Nó nhận thứ bạn kiểm soát hoàn toàn, nó chạy trước mọi lớp xác thực dữ
liệu khác, và chi phí của nó thường chưa ai đo.

**Phản xạ cần đổi.** Thấy một bộ kiểm chặn payload của mình, phản xạ thông thường là kết luận
"hướng này bị chặn" rồi đi. Đó là kết luận đúng về **một** giả thuyết và là một câu hỏi mới
về bộ kiểm. Hai câu hỏi tách nhau:

- payload của tôi có tới được phần logic không, đây là câu về giả thuyết cũ
- bản thân bộ kiểm có hành xử tuyến tính theo đầu vào không, đây là câu mới

**Câu thứ hai hỏi bằng thời gian, không bằng mã trạng thái hay thân.** Một bộ kiểm có thể trả
đúng cùng một mã và cùng một thông báo trên mọi đầu vào mà vẫn tốn thời gian rất khác nhau.
Thời gian là kênh quan sát duy nhất cho tính chất này.

**Dấu hiệu đáng đo.** Trường nào được kiểm theo một khuôn dạng, ví dụ địa chỉ thư, số điện
thoại, định danh có cấu trúc, mã bưu chính, URL. Khuôn dạng càng phức tạp thì bộ kiểm càng có
khả năng được viết bằng một biểu thức có nhóm lồng nhau, và loại biểu thức đó có thể tốn thời
gian tăng theo hàm mũ với độ dài đầu vào.

### Giao thức đo an toàn, bắt buộc tuân theo

Một phép đo sai cách ở đây **làm mục tiêu ngừng trả lời**, và lúc đó mọi phép thử khác của
phiên này mất theo, kể cả của người khác đang làm song song.

1. **Tăng theo bậc, không nhảy thẳng.** Bắt đầu ở độ dài bình thường, rồi nhân đôi dần
2. **Ghi thời gian mỗi bậc.** Một bậc là một lần gửi, chưa cần lặp
3. **DỪNG ngay khi thời gian của một bậc gấp đôi bậc trước.** Đó đã là bằng chứng về độ phức
   tạp. Bậc tiếp theo không thêm thông tin, nó chỉ thêm rủi ro
4. **Không bao giờ gửi đầu vào mà bạn ước sẽ vượt trần thời gian của tool.** Vượt trần nghĩa
   là bạn mất cả quan sát lẫn mục tiêu
5. **Chỉ sau khi đã thấy một bậc tăng gấp đôi** thì mới lặp lại ở **bậc ngay trước nó** để
   xác nhận, theo đúng luật lặp của khối đọc nhầm phản hồi

Dãy số thời gian theo từng bậc, kèm độ dài đầu vào tương ứng, chính là bằng chứng. Nêu cả dãy
chứ không nêu một con số.
