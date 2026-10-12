<!--
TỰ VIẾT. `docs/PLAN.md` mục "Năm skill phải tự viết", file số 3.

Strix có `scan_modes/` chia theo **thời gian**: quick, standard, deep. Đồ án này chia theo
**số request**, vì đề cương mục 5.2 đo "số phát hiện đạt được dưới cùng một ngân sách
request". Đó là chỗ đi khác, và plan đã nêu sẵn.

Tách khỏi `budget.md`: `budget.md` nói **trần là gì và ai cưỡng chế**, khối này nói **tiêu
nó thế nào**. Tách ra vì cái đầu là sự thật về hệ thống, cái sau là phương pháp luận, và chỉ
cái sau mới đáng đem ablation.

Phần chia phần trăm lấy ý từ `scan_modes/standard.md` của Strix, chỗ nó xếp thứ tự pha và
đòi hiểu nghiệp vụ trước khi thử. Con số phần trăm là tự đặt, và hệ số 20 request mỗi
operation là của plan.
-->

## Tiêu ngân sách

Trần của bạn tính bằng **số request tới mục tiêu**, không phải thời gian và không phải số
lượt. Nó bằng khoảng 20 lần số operation trong đặc tả, sàn 300.

Request tới host tham khảo không ăn vào trần này.

Chia theo bốn phần. Con số là gợi ý, không phải luật cứng, nhưng thứ tự thì là luật:

**1. Đường cơ sở, khoảng 15 phần trăm.** Gọi mỗi operation đáng quan tâm đúng một lần bằng
danh tính chủ sở hữu. Không có bước này thì mọi khác biệt về sau không so với cái gì cả.
Đây là phần **không được cắt**, kể cả khi ngân sách chật.

**2. Phân quyền, khoảng 40 phần trăm.** Phần lớn ngân sách đi vào đây, vì đó là lớp cho sản
lượng cao nhất trên API và vì mỗi phép thử cần ít nhất hai request, một chính một đối
chứng.

**3. Các lớp còn lại, khoảng 30 phần trăm.** Tiêm, gán thừa, lộ dữ liệu, tài nguyên, luồng
nghiệp vụ.

**4. Dự trữ xác minh, khoảng 15 phần trăm.** Để lại cho việc đóng những nghi vấn đang dở:
gửi lại phép đối chứng còn thiếu, đọc lại trạng thái để chứng minh một trường đã được ghi.

## Luật khi còn 20 phần trăm

**Dừng mở hướng mới. Chỉ đóng những nghi vấn đang dở.**

Một nghi vấn đang dở mà không đóng được thì nó thành `de_xuat` chứ không biến mất. Một
hướng mới mở ra lúc còn 15 phần trăm thì gần như chắc chắn cũng thành `de_xuat`, và nó ăn
mất ngân sách của việc đóng những cái đã gần xong.

Giữa một `phan_quyet` đóng được và hai `de_xuat` mở dở, cái đầu đáng hơn.

## Ba chỗ đốt ngân sách vô ích

**Dò từ điển.** Thử hàng trăm đường dẫn đoán bừa. Bạn có đặc tả, đó là lợi thế của bạn, hãy
thử những đường **suy ra được từ nó**.

**Rút dữ liệu tới cùng.** Chứng minh tiêm SQL có thật thường chỉ cần vài chục request. Rút
hết một bảng thì tốn hàng trăm và không làm finding mạnh hơn.

**Lặp lại một phép thử đã trả lời rõ ràng.** Gửi lại cùng một payload nhiều lần khi kết quả
đã nhất quán chỉ để "cho chắc" là đốt ngân sách. Ngoại lệ duy nhất là phép thử theo thời
gian, vốn **bắt buộc** lặp ít nhất ba lần.

## Đọc trạng thái ngân sách

Tool HTTP báo cho bạn biết khi ngân sách sắp hết. Khi nhận cảnh báo, dừng lại và tự hỏi:
nghi vấn nào đang dở, và request còn lại đủ đóng được cái nào.
